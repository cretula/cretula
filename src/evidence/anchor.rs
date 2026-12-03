// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Trust anchor statements. This module fixes the bytes: fields,
//! message, id, and the rules one statement must keep on its own. The
//! chain rules are in [`super::chain`].

use super::{DOMAIN_ANCHOR, DOMAIN_ANCHOR_ID, PublicKey, Sig, ce_of, digest, fixed, hash_value, opt_hash_value};
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};

/// Largest `CE(statement)`, in bytes.
pub const MAX_ANCHOR_LEN: usize = 32 << 10;
/// Most entries of `withdrawn`; past that the owner raises `release_floor`.
pub const MAX_WITHDRAWN: usize = 64;
/// Fewest and most owner keys.
const OWNER_KEYS: std::ops::RangeInclusive<usize> = 1..=2;
/// Most maintainer keys, and most release keys.
const MAX_ROLE_KEYS: usize = 4;
/// Most automation keys.
const MAX_AUTOMATION_KEYS: usize = 2;

/// An anchor role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// The owner.
    Owner,
    /// The maintainer.
    Maintainer,
    /// The release signer.
    Release,
    /// The automation key held by unattended build and CI jobs; the trust
    /// anchor decides which key holds this role. Ed25519 only, never carries
    /// a cut.
    Automation,
}

impl Role {
    /// Every role, in field order.
    pub const ALL: [Role; 4] = [Role::Owner, Role::Maintainer, Role::Release, Role::Automation];

    /// Its name in the statement, which is also its reserved actor name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Maintainer => "maintainer",
            Role::Release => "release",
            Role::Automation => "automation",
        }
    }

    fn parse(s: &str) -> Result<Role> {
        Ok(match s {
            "owner" => Role::Owner,
            "maintainer" => Role::Maintainer,
            "release" => Role::Release,
            "automation" => Role::Automation,
            _ => return Err(Error::invalid("anchor role is unknown")),
        })
    }

    /// The role whose reserved actor name is `actor`.
    #[must_use]
    pub fn of_actor(actor: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == actor)
    }
}

/// Why a key was revoked. Both end the key the same way for unchained
/// signatures; the label is an audit record and a tool default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revocation {
    /// Normal retirement.
    Retired,
    /// The key leaked.
    Compromised,
}

impl Revocation {
    fn as_str(self) -> &'static str {
        match self {
            Revocation::Retired => "retired",
            Revocation::Compromised => "compromised",
        }
    }

    fn parse(s: &str) -> Result<Revocation> {
        Ok(match s {
            "retired" => Revocation::Retired,
            "compromised" => Revocation::Compromised,
            _ => return Err(Error::invalid("anchor revocation kind is unknown")),
        })
    }
}

/// One revoked key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked {
    /// The key.
    pub key: PublicKey,
    /// The role it had.
    pub role: Role,
    /// Why.
    pub kind: Revocation,
    /// For a release key: release seals it signed count up to this
    /// `(seq, seal_id)` on the chain; `None` means none count. Only release
    /// keys carry a cut.
    pub cut: Option<(u64, Hash)>,
}

/// One statement of the anchor chain. `trust/anchor.vtx` holds the chain;
/// it is never part of a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorStatement {
    /// Position from 0 (the genesis anchor).
    pub seq: u64,
    /// `anchor_id` of the previous statement; `None` exactly for seq 0.
    pub prev: Option<Hash>,
    /// 1 or 2 owner keys; exactly one of them signs the next statement.
    /// Every key list is strictly ascending by stored key bytes.
    pub owner_keys: Vec<PublicKey>,
    /// 0 to 4 maintainer keys.
    pub maintainer_keys: Vec<PublicKey>,
    /// 0 to 4 release keys (current and next).
    pub release_keys: Vec<PublicKey>,
    /// 0 to 2 automation keys, Ed25519 only.
    pub automation_keys: Vec<PublicKey>,
    /// Revoked keys; only grows along the chain.
    pub revoked: Vec<Revoked>,
    /// Release seals with a `seq` below this are withdrawn. Never
    /// falls along the chain.
    pub release_floor: u64,
    /// Withdrawn release seals `(seq, seal_id)`, strictly ascending, each at
    /// or above `release_floor`, at most [`MAX_WITHDRAWN`]. Along the chain
    /// an entry leaves only when the floor rises past it.
    pub withdrawn: Vec<(u64, Hash)>,
    /// Signatures over [`AnchorStatement::signing_message`], keys strictly
    /// ascending.
    pub sigs: Vec<Sig>,
}

fn keys_value(keys: &[PublicKey]) -> Value {
    Value::List(keys.iter().map(|k| Value::Bytes(k.bytes())).collect())
}

fn keys_from(v: &Value, what: &str) -> Result<Vec<PublicKey>> {
    match v {
        Value::List(l) => l
            .iter()
            .map(|k| match k {
                Value::Bytes(b) => PublicKey::from_bytes(b),
                _ => Err(Error::invalid(&format!("{what} must be bytes"))),
            })
            .collect(),
        _ => Err(Error::invalid(&format!("{what} list must be a list"))),
    }
}

fn i64_of(n: u64, what: &str) -> Result<i64> {
    i64::try_from(n).map_err(|_| Error::invalid(&format!("{what} must fit in i64")))
}

impl AnchorStatement {
    fn body(&self) -> Result<Vec<(String, Value)>> {
        let mut revoked = Vec::with_capacity(self.revoked.len());
        for r in &self.revoked {
            let cut = match &r.cut {
                None => Value::Null,
                Some((seq, id)) => Value::List(vec![Value::Int(i64_of(*seq, "cut seq")?), hash_value(id)]),
            };
            revoked.push(Value::Map(vec![
                ("key".to_owned(), Value::Bytes(r.key.bytes())),
                ("role".to_owned(), Value::Str(r.role.as_str().to_owned())),
                ("kind".to_owned(), Value::Str(r.kind.as_str().to_owned())),
                ("cut".to_owned(), cut),
            ]));
        }
        let mut withdrawn = Vec::with_capacity(self.withdrawn.len());
        for (seq, id) in &self.withdrawn {
            withdrawn.push(Value::List(vec![Value::Int(i64_of(*seq, "withdrawn seq")?), hash_value(id)]));
        }
        Ok(vec![
            ("seq".to_owned(), Value::Int(i64_of(self.seq, "anchor seq")?)),
            ("prev".to_owned(), opt_hash_value(self.prev.as_ref())),
            ("owner_keys".to_owned(), keys_value(&self.owner_keys)),
            ("maintainer_keys".to_owned(), keys_value(&self.maintainer_keys)),
            ("release_keys".to_owned(), keys_value(&self.release_keys)),
            ("automation_keys".to_owned(), keys_value(&self.automation_keys)),
            ("revoked".to_owned(), Value::List(revoked)),
            ("release_floor".to_owned(), Value::Int(i64_of(self.release_floor, "release floor")?)),
            ("withdrawn".to_owned(), Value::List(withdrawn)),
        ])
    }

    /// The keys of `role`.
    #[must_use]
    pub fn keys(&self, role: Role) -> &[PublicKey] {
        match role {
            Role::Owner => &self.owner_keys,
            Role::Maintainer => &self.maintainer_keys,
            Role::Release => &self.release_keys,
            Role::Automation => &self.automation_keys,
        }
    }

    /// The whole statement as a canonical value (a map in field order).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] or [`Error::Limit`] when a rule of
    /// [`AnchorStatement::check`] is broken.
    pub fn to_value(&self) -> Result<Value> {
        self.check()?;
        self.value_unchecked()
    }

    fn value_unchecked(&self) -> Result<Value> {
        let mut fields = self.body()?;
        fields.push((
            "sigs".to_owned(),
            Value::List(self.sigs.iter().map(Sig::to_value).collect()),
        ));
        Ok(Value::Map(fields))
    }

    /// `CE` of the whole statement.
    ///
    /// # Errors
    ///
    /// As [`AnchorStatement::to_value`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        ce_of(&self.to_value()?)
    }

    /// Reads a statement from its `CE` bytes and rejects any other
    /// encoding of it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the bytes are not a canonical statement.
    pub fn decode(bytes: &[u8]) -> Result<AnchorStatement> {
        if bytes.len() > MAX_ANCHOR_LEN {
            return Err(Error::Limit {
                what: "anchor statement",
                max: MAX_ANCHOR_LEN as u64,
            });
        }
        let v = ce::decode(bytes).map_err(|e| Error::invalid(&format!("anchor statement: {e}")))?;
        let s = AnchorStatement::from_value(&v)?;
        if s.encode()? != bytes {
            return Err(Error::invalid("anchor statement is not in its canonical layout"));
        }
        Ok(s)
    }

    /// Reads a statement from its value.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other layout or a broken rule.
    pub fn from_value(v: &Value) -> Result<AnchorStatement> {
        let Value::Map(m) = v else {
            return Err(Error::invalid("anchor statement must be a map"));
        };
        let names = [
            "seq",
            "prev",
            "owner_keys",
            "maintainer_keys",
            "release_keys",
            "automation_keys",
            "revoked",
            "release_floor",
            "withdrawn",
            "sigs",
        ];
        if m.len() != names.len() || m.iter().zip(names).any(|((n, _), want)| n != want) {
            return Err(Error::invalid("anchor statement fields are not in their canonical layout"));
        }
        let get = |i: usize| m.get(i).map(|(_, v)| v).ok_or_else(|| Error::invalid("anchor field is missing"));
        let seq = match get(0)? {
            Value::Int(n) => u64::try_from(*n).map_err(|_| Error::invalid("anchor seq must not be negative"))?,
            _ => return Err(Error::invalid("anchor seq must be an int")),
        };
        let prev = match get(1)? {
            Value::Null => None,
            Value::Bytes(b) => Some(Hash(fixed(b, "anchor prev")?)),
            _ => return Err(Error::invalid("anchor prev must be bytes or null")),
        };
        let owner_keys = keys_from(get(2)?, "owner key")?;
        let maintainer_keys = keys_from(get(3)?, "maintainer key")?;
        let release_keys = keys_from(get(4)?, "release key")?;
        let automation_keys = keys_from(get(5)?, "automation key")?;
        let Value::List(rl) = get(6)? else {
            return Err(Error::invalid("anchor revoked must be a list"));
        };
        let revoked = rl.iter().map(revoked_from).collect::<Result<Vec<_>>>()?;
        let release_floor = match get(7)? {
            Value::Int(n) => u64::try_from(*n).map_err(|_| Error::invalid("anchor release floor must not be negative"))?,
            _ => return Err(Error::invalid("anchor release floor must be an int")),
        };
        let Value::List(wl) = get(8)? else {
            return Err(Error::invalid("anchor withdrawn must be a list"));
        };
        let withdrawn = wl.iter().map(withdrawn_from).collect::<Result<Vec<_>>>()?;
        let Value::List(sl) = get(9)? else {
            return Err(Error::invalid("anchor sigs must be a list"));
        };
        let sigs = sl.iter().map(Sig::from_value).collect::<Result<Vec<_>>>()?;
        let s = AnchorStatement {
            seq,
            prev,
            owner_keys,
            maintainer_keys,
            release_keys,
            automation_keys,
            revoked,
            release_floor,
            withdrawn,
            sigs,
        };
        s.check()?;
        Ok(s)
    }

    /// `"cretula/v1/anchor\0" || CE(Map of every field but sigs)`.
    ///
    /// # Errors
    ///
    /// As [`AnchorStatement::to_value`].
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = DOMAIN_ANCHOR.to_vec();
        out.extend_from_slice(&ce_of(&Value::Map(self.body()?))?);
        Ok(out)
    }

    /// `anchor_id = SHA256("cretula/v1/anchor-id\0" || CE(whole statement))`.
    ///
    /// # Errors
    ///
    /// As [`AnchorStatement::to_value`].
    pub fn id(&self) -> Result<Hash> {
        Ok(digest(&[DOMAIN_ANCHOR_ID, &self.encode()?]))
    }

    /// Rules one statement keeps on its own: 1 or 2 owner keys, at most 4
    /// maintainer and 4 release keys, at most 2 automation keys and those
    /// Ed25519; each key list strictly ascending by stored bytes; `prev`
    /// absent exactly at seq 0 and never zero; no key twice across the four
    /// roles; no revoked key in a role; no key revoked twice; a cut only on
    /// a release key; `withdrawn` strictly ascending, at most
    /// [`MAX_WITHDRAWN`], each `seq` at least 1 and at least
    /// `release_floor`, no zero seal id; signature keys strictly ascending;
    /// `CE` at most [`MAX_ANCHOR_LEN`]. Chain rules (signers, growing
    /// revocations, one identity per key) are [`super::chain`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] or [`Error::Limit`] naming the first broken rule.
    pub fn check(&self) -> Result<()> {
        if !OWNER_KEYS.contains(&self.owner_keys.len()) {
            return Err(Error::invalid("anchor must name 1 or 2 owner keys"));
        }
        if self.maintainer_keys.len() > MAX_ROLE_KEYS || self.release_keys.len() > MAX_ROLE_KEYS {
            return Err(Error::invalid("anchor names at most 4 maintainer and 4 release keys"));
        }
        if self.automation_keys.len() > MAX_AUTOMATION_KEYS {
            return Err(Error::invalid("anchor names at most 2 automation keys"));
        }
        if self.automation_keys.iter().any(PublicKey::is_rsa) {
            return Err(Error::invalid("automation keys are Ed25519 only"));
        }
        for role in Role::ALL {
            if self.keys(role).windows(2).any(|w| matches!(w, [a, b] if a.bytes() >= b.bytes())) {
                return Err(Error::invalid("anchor role keys must strictly ascend by bytes"));
            }
        }
        if (self.seq == 0) != self.prev.is_none() || self.prev == Some(Hash::ZERO) {
            return Err(Error::invalid("anchor prev is absent exactly at seq 0 and never zero"));
        }
        if self.withdrawn.len() > MAX_WITHDRAWN {
            return Err(Error::invalid("anchor withdraws at most 64 release seals; raise release_floor"));
        }
        if self.withdrawn.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(Error::invalid("anchor withdrawn must strictly ascend"));
        }
        if self.withdrawn.iter().any(|(seq, id)| *seq == 0 || *seq < self.release_floor || *id == Hash::ZERO) {
            return Err(Error::invalid("a withdrawn seal has seq at least 1 and the floor, and a nonzero id"));
        }
        let mut role_keys: Vec<Vec<u8>> = Role::ALL.iter().flat_map(|r| self.keys(*r)).map(PublicKey::bytes).collect();
        role_keys.sort_unstable();
        if role_keys.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(Error::invalid("anchor key appears twice across roles"));
        }
        let mut revoked: Vec<Vec<u8>> = self.revoked.iter().map(|r| r.key.bytes()).collect();
        revoked.sort_unstable();
        if revoked.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(Error::invalid("anchor revokes one key twice"));
        }
        if revoked.iter().any(|k| role_keys.binary_search(k).is_ok()) {
            return Err(Error::invalid("a revoked key is listed in a role"));
        }
        if self.revoked.iter().any(|r| r.cut.is_some() && r.role != Role::Release) {
            return Err(Error::invalid("only a release key carries a cut"));
        }
        if self.revoked.iter().any(|r| r.cut.is_some_and(|(_, id)| id == Hash::ZERO)) {
            return Err(Error::invalid("anchor cut seal id is zero"));
        }
        if self.sigs.windows(2).any(|w| matches!(w, [a, b] if a.key().bytes() >= b.key().bytes())) {
            return Err(Error::invalid("anchor signature keys must strictly ascend"));
        }
        let len = ce_of(&self.value_unchecked()?)?.len();
        if len > MAX_ANCHOR_LEN {
            return Err(Error::Limit {
                what: "anchor statement",
                max: MAX_ANCHOR_LEN as u64,
            });
        }
        Ok(())
    }
}

fn withdrawn_from(v: &Value) -> Result<(u64, Hash)> {
    let bad = || Error::invalid("anchor withdrawn entry must be [seq, seal_id]");
    match v {
        Value::List(p) => match p.as_slice() {
            [Value::Int(seq), Value::Bytes(id)] => {
                Ok((u64::try_from(*seq).map_err(|_| bad())?, Hash(fixed(id, "withdrawn seal id")?)))
            }
            _ => Err(bad()),
        },
        _ => Err(bad()),
    }
}

fn revoked_from(v: &Value) -> Result<Revoked> {
    let bad = || Error::invalid("anchor revocation must be {key, role, kind, cut}");
    let Value::Map(m) = v else {
        return Err(bad());
    };
    let [(k, Value::Bytes(key)), (r, Value::Str(role)), (c, Value::Str(kind)), (u, cut)] = m.as_slice() else {
        return Err(bad());
    };
    if k != "key" || r != "role" || c != "kind" || u != "cut" {
        return Err(bad());
    }
    let cut = match cut {
        Value::Null => None,
        Value::List(p) => match p.as_slice() {
            [Value::Int(seq), Value::Bytes(id)] => Some((
                u64::try_from(*seq).map_err(|_| bad())?,
                Hash(fixed(id, "cut seal id")?),
            )),
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    };
    Ok(Revoked {
        key: PublicKey::from_bytes(key)?,
        role: Role::parse(role)?,
        kind: Revocation::parse(kind)?,
        cut,
    })
}
