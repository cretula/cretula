// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Member container and the offline checks around one proof or one slice.
//!
//! A Member file is the header [`HEADER`], one unsigned LEB128 length, and
//! exactly that many bytes of one [`Proof`](crate::proof::Proof). Nothing
//! follows. The whole file is at most [`MAX_PROOF_LEN`] bytes, the same cap
//! as a proof. The container does not carry seal bytes, an anchor chain, or
//! the nine grade tables.
//!
//! [`verify_member`](self::verify_member) checks inclusion with
//! [`verify_proof`](crate::proof::verify_proof) and
//! [`Verified::check`](crate::proof::Verified::check). That column says the
//! record version sits in the signed tree of level at least L. It does not
//! say the record's grade is exactly L. Snapshot role, scope, state, view,
//! and the genesis anchor id are a second column. They come from the caller.
//! A hash inside the proof is not a genesis anchor. That column verifies no
//! signature: it only checks the caller's claim is consistent with the root
//! the math rebuilt, and the report says `trust claim-consistent` and
//! `signature unchecked`. Whether a Snapshot signed that root is for the
//! caller to establish apart. The table and id lines are escaped, so a
//! line break in an id cannot forge another line.
//!
//! Slices use [`Slice::decode`](crate::proof::Slice::decode) and
//! [`verify_slice`](crate::proof::verify_slice). Trust for a slice is still
//! the caller's claim. Formal packs are not opened here.

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::proof::{self, Proof, Slice, Tree, MAX_PROOF_LEN, MAX_SLICE_LEN};
use crate::varint;

/// First bytes of a Member file, including the line feed.
pub const HEADER: &str = "cretula-member 1\n";

/// One inclusion proof in a Member container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    proof: Proof,
}

impl Member {
    /// Wraps `proof`. The proof is not verified yet.
    ///
    /// # Errors
    ///
    /// The proof's own encoding, or a container larger than [`MAX_PROOF_LEN`].
    pub fn new(proof: Proof) -> Result<Self> {
        let member = Self { proof };
        member.encode()?;
        Ok(member)
    }

    /// The proof this container holds.
    #[must_use]
    pub fn proof(&self) -> &Proof {
        &self.proof
    }

    /// Header, length, and proof bytes.
    ///
    /// # Errors
    ///
    /// The proof's own encoding, or a container larger than [`MAX_PROOF_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let proof = self.proof.encode()?;
        let mut out = Vec::with_capacity(HEADER.len() + 10 + proof.len());
        out.extend_from_slice(HEADER.as_bytes());
        varint::encode_u64(proof.len() as u64, &mut out);
        out.extend_from_slice(&proof);
        reject_overlong(out.len())?;
        Ok(out)
    }

    /// Reads one Member file. The length must consume the rest of `bytes`.
    ///
    /// # Errors
    ///
    /// Too long, truncated, a missing header, trailing bytes, or a proof
    /// encoding [`Proof::decode`](Proof::decode) refuses.
    /// [`Error::Unsupported`] for a `cretula-member <n>` header with another
    /// decimal version.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        reject_overlong(bytes.len())?;
        let Some(rest) = bytes.strip_prefix(HEADER.as_bytes()) else {
            if let Some(found) = other_version(bytes) {
                return Err(Error::Unsupported { found: (found, 0), supported: (1, 0) });
            }
            return Err(Error::Tampered {
                what: "member header is missing",
            });
        };
        let (n, used) = read_len(rest)?;
        if n > MAX_PROOF_LEN {
            return Err(Error::Limit {
                what: "member length",
                max: MAX_PROOF_LEN as u64,
            });
        }
        let after = rest.get(used..).ok_or(Error::Tampered {
            what: "member is truncated",
        })?;
        let Some((proof_bytes, tail)) = after.split_at_checked(n) else {
            return Err(Error::Tampered {
                what: "member is truncated",
            });
        };
        if !tail.is_empty() {
            return Err(Error::Tampered {
                what: "member has trailing bytes",
            });
        }
        Ok(Self {
            proof: Proof::decode(proof_bytes)?,
        })
    }
}

/// The version of a `cretula-member <n>\n` header other than 1: `<n>` is
/// one to five decimal digits with no leading zero and fits a `u16`.
fn other_version(bytes: &[u8]) -> Option<u16> {
    let rest = bytes.strip_prefix(b"cretula-member ")?;
    let end = rest.iter().take(6).position(|byte| *byte == b'\n')?;
    let digits = &rest[..end];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) || (digits.len() > 1 && digits[0] == b'0') {
        return None;
    }
    let found: u16 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    (found != 1).then_some(found)
}

/// What the caller claims the Member proof shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    /// Trusted root. [`verify_proof`](crate::proof::verify_proof) uses this,
    /// not a root read out of an untrusted file as authority.
    pub root: Hash,
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record version ([`Verified::record_hash`](crate::proof::Verified::record_hash)).
    pub version: Hash,
    /// The level tree `L` in "level at least L".
    pub threshold: u8,
}

/// Snapshot signer the caller says signed the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Owner key on the caller's anchor chain.
    Owner,
    /// Maintainer key on the caller's anchor chain.
    Maintainer,
    /// A release key. Not a snapshot signer.
    Release,
    /// A batch key. Not a snapshot signer.
    Batch,
}

/// What the caller says the snapshot covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The snapshot signs a state.
    Snapshot,
    /// A release scope.
    Release,
    /// A pack scope.
    Pack,
    /// A single record scope.
    Record,
}

/// Trust the caller supplies. None of these fields are read from the proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    /// Genesis or other anchor id the caller trusts. `None` and the zero
    /// hash are both unspecified.
    pub anchor_id: Option<Hash>,
    /// Snapshot role the caller attributes to the signer.
    pub role: Role,
    /// Scope the caller attributes to the snapshot.
    pub scope: Scope,
    /// State hash the caller says the snapshot signs.
    pub state: Hash,
    /// Viewpoint id on the caller's anchor chain. The zero hash is refused.
    pub view: Hash,
}

/// Why the trust column refused a claim the math column accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// No caller anchor id.
    Anchor,
    /// Role is not owner or maintainer.
    Role,
    /// Scope is not a snapshot.
    Scope,
    /// State hash is not the root the math column rebuilt.
    State,
    /// Viewpoint id is missing.
    View,
}

impl TrustError {
    /// Stable token printed after `trust_error`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Anchor => "anchor",
            Self::Role => "role",
            Self::Scope => "scope",
            Self::State => "state",
            Self::View => "view",
        }
    }
}

/// Inclusion result, separate from [`TrustReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MathReport {
    /// `member` or `slice`.
    pub claim: &'static str,
    /// Root the bytes rebuilt.
    pub root: Hash,
    /// Record version, for a Member claim.
    pub version: Option<Hash>,
    /// `L` for a Member claim. The report prints it as a threshold.
    pub threshold: Option<u8>,
    /// Tree a slice was checked against. Absent for a Member claim so the
    /// report cannot be read as an exact grade.
    pub tree: Option<Tree>,
    /// Table, for a Member claim.
    pub table: Option<String>,
    /// Record id, for a Member claim.
    pub id: Option<String>,
}

/// Caller trust that matched the math result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustReport {
    /// Anchor id from the caller.
    pub anchor_id: Hash,
    /// Role from the caller.
    pub role: Role,
    /// Scope from the caller.
    pub scope: Scope,
    /// State hash from the caller, equal to the rebuilt root.
    pub state: Hash,
    /// Viewpoint id from the caller.
    pub view: Hash,
}

/// Trust column. Unchecked when the math column already failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustColumn {
    /// Math failed first.
    Unchecked,
    /// Caller trust matches the rebuilt root.
    Ok(TrustReport),
    /// Math holds and trust does not.
    Fail(TrustError),
}

/// The two columns of one offline check.
#[derive(Debug)]
pub struct Columns {
    /// Inclusion and the caller's expected record, or the slice tree.
    pub math: std::result::Result<MathReport, Error>,
    /// Snapshot trust. Not consulted when `math` is an error.
    pub trust: TrustColumn,
}

impl Columns {
    /// Process status: `0` both accepted, `2` math failed, `3` trust failed.
    /// "Trust accepted" means the caller's claim is consistent with the
    /// rebuilt root; no signature is verified here.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.math.is_err() {
            2
        } else if matches!(self.trust, TrustColumn::Ok(_)) {
            0
        } else {
            3
        }
    }

    /// Line-oriented report. `input` is `member`, `proof`, `slice`, or `pack`.
    /// A Member claim prints `threshold >=L` and does not print a grade.
    #[must_use]
    pub fn render(&self, input: &str) -> String {
        let mut out = String::new();
        out.push_str("cretula-verify 1\n");
        out.push_str(&format!("input {input}\n"));
        let math = match &self.math {
            Ok(math) => math,
            Err(err) => {
                out.push_str("math fail\n");
                out.push_str(&format!("math_error {err}\n"));
                return out;
            }
        };
        out.push_str(&format!("claim {}\n", math.claim));
        out.push_str(&format!("root {}\n", math.root.to_hex()));
        if let Some(version) = &math.version {
            out.push_str(&format!("version {}\n", version.to_hex()));
        }
        if let Some(threshold) = math.threshold {
            out.push_str(&format!("threshold >={threshold}\n"));
        }
        if let Some(tree) = math.tree {
            out.push_str(&format!("tree {}\n", tree_word(tree)));
        }
        if let Some(table) = &math.table {
            out.push_str(&format!("table {}\n", table.escape_debug()));
        }
        if let Some(id) = &math.id {
            out.push_str(&format!("id {}\n", id.escape_debug()));
        }
        out.push_str("math ok\n");
        match &self.trust {
            TrustColumn::Ok(trust) => {
                // Every value below is the caller's; no seal was read.
                out.push_str("trust claim-consistent\n");
                out.push_str("signature unchecked\n");
                out.push_str(&format!("anchor {}\n", trust.anchor_id.to_hex()));
                out.push_str(&format!("role {}\n", role_name(trust.role)));
                out.push_str(&format!("scope {}\n", scope_name(trust.scope)));
                out.push_str(&format!("state {}\n", trust.state.to_hex()));
                out.push_str(&format!("view {}\n", trust.view.to_hex()));
            }
            TrustColumn::Fail(err) => {
                out.push_str("trust fail\n");
                out.push_str(&format!("trust_error {}\n", err.code()));
            }
            TrustColumn::Unchecked => out.push_str("trust unchecked\n"),
        }
        out
    }
}

/// Decodes a Member file and checks it against `expect` and `trust`.
#[must_use]
pub fn verify_member(bytes: &[u8], expect: &Expect, trust: &Trust) -> Columns {
    let member = match Member::decode(bytes) {
        Ok(member) => member,
        Err(err) => return math_failed(err),
    };
    finish(math_member(member.proof(), expect), trust)
}

/// Checks proof text ([`Proof::from_text`](Proof::from_text)) as a Member claim.
#[must_use]
pub fn verify_proof_text(text: &str, expect: &Expect, trust: &Trust) -> Columns {
    if text.len() > MAX_PROOF_LEN.saturating_mul(2) {
        return math_failed(Error::Limit {
            what: "proof text",
            max: (MAX_PROOF_LEN as u64).saturating_mul(2),
        });
    }
    let proof = match Proof::from_text(text) {
        Ok(proof) => proof,
        Err(err) => return math_failed(err),
    };
    finish(math_member(&proof, expect), trust)
}

/// Decodes slice bytes and checks them against `root`, `tree`, and `trust`.
#[must_use]
pub fn verify_slice_bytes(bytes: &[u8], root: &Hash, tree: Tree, trust: &Trust) -> Columns {
    finish(math_slice(bytes, root, tree), trust)
}

fn math_failed(err: Error) -> Columns {
    Columns {
        math: Err(err),
        trust: TrustColumn::Unchecked,
    }
}

fn finish(math: Result<MathReport>, trust: &Trust) -> Columns {
    let math = match math {
        Ok(math) => math,
        Err(err) => return math_failed(err),
    };
    let trust = match supplied_anchor(trust) {
        Ok(anchor_id) => match judge(&math.root, anchor_id, trust) {
            Ok(report) => TrustColumn::Ok(report),
            Err(err) => TrustColumn::Fail(err),
        },
        Err(err) => TrustColumn::Fail(err),
    };
    Columns {
        math: Ok(math),
        trust,
    }
}

fn math_member(proof: &Proof, expect: &Expect) -> Result<MathReport> {
    let verified = proof::verify_proof(proof, &expect.root)?;
    verified.check(
        Tree::Level(expect.threshold),
        &expect.table,
        &expect.id,
        Some(&expect.version),
    )?;
    Ok(MathReport {
        claim: "member",
        root: verified.root,
        version: Some(verified.record_hash),
        threshold: Some(expect.threshold),
        tree: None,
        table: Some(verified.table),
        id: Some(verified.id),
    })
}

fn math_slice(bytes: &[u8], root: &Hash, tree: Tree) -> Result<MathReport> {
    if bytes.len() > MAX_SLICE_LEN {
        return Err(Error::Limit {
            what: "slice length",
            max: MAX_SLICE_LEN as u64,
        });
    }
    let slice = Slice::decode(bytes)?;
    let contents = proof::verify_slice(&slice, root)?;
    if contents.tree != tree {
        return Err(Error::invalid("slice is for another tree"));
    }
    Ok(MathReport {
        claim: "slice",
        root: contents.root,
        version: None,
        threshold: None,
        tree: Some(contents.tree),
        table: None,
        id: None,
    })
}

/// Caller anchor only. The proof is intentionally not an argument.
fn supplied_anchor(trust: &Trust) -> std::result::Result<Hash, TrustError> {
    match trust.anchor_id {
        Some(id) if id != Hash::ZERO => Ok(id),
        _ => Err(TrustError::Anchor),
    }
}

fn judge(root: &Hash, anchor_id: Hash, trust: &Trust) -> std::result::Result<TrustReport, TrustError> {
    if !matches!(trust.role, Role::Owner | Role::Maintainer) {
        return Err(TrustError::Role);
    }
    if trust.scope != Scope::Snapshot {
        return Err(TrustError::Scope);
    }
    if trust.state != *root {
        return Err(TrustError::State);
    }
    if trust.view == Hash::ZERO {
        return Err(TrustError::View);
    }
    Ok(TrustReport {
        anchor_id,
        role: trust.role,
        scope: trust.scope,
        state: trust.state,
        view: trust.view,
    })
}

fn reject_overlong(len: usize) -> Result<()> {
    if len > MAX_PROOF_LEN {
        return Err(Error::Limit {
            what: "member length",
            max: MAX_PROOF_LEN as u64,
        });
    }
    Ok(())
}

fn read_len(bytes: &[u8]) -> Result<(usize, usize)> {
    let (n, used) = varint::decode_u64(bytes).map_err(|_| Error::Tampered {
        what: "member length is not a varint",
    })?;
    let n = usize::try_from(n).map_err(|_| Error::Tampered {
        what: "member length does not fit",
    })?;
    Ok((n, used))
}

fn tree_word(tree: Tree) -> String {
    match tree {
        Tree::Db => "db".to_owned(),
        Tree::Level(level) => format!("level {level}"),
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Maintainer => "maintainer",
        Role::Release => "release",
        Role::Batch => "batch",
    }
}

fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Snapshot => "snapshot",
        Scope::Release => "release",
        Scope::Pack => "pack",
        Scope::Record => "record",
    }
}
