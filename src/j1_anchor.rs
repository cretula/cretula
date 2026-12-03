// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The effective anchor chain of a store (gate key space `0x01`). `load_git`
//! judges every step with it, and grading reads the effective chain of the
//! graded snapshot from the store ([`grading_input`]).
//!
//! # The candidate: `trust/anchor.vtx`
//!
//! The file is a canonical `.vtx` dump ([`vtx::parse_bytes`]) with header
//! `table=anchor scope=_`. Record `i` has id `i` as 20 decimal digits
//! (zero-padded, so id order is seq order), one field `statement` holding
//! the bytes of [`AnchorStatement::encode`], and an all-zero nonce. Any
//! other layout is [`CandidateFault::Layout`]. The file never enters a root.
//!
//! [`candidate_of_changes`] reads the file a step leaves, [`candidate_at`]
//! the file of any commit. Both look the exact path up in the commit's own
//! tree: no entry is [`Candidate::Absent`]; an entry that is not a regular
//! blob (a directory, a symbolic link, a submodule) or exceeds the Git
//! source's size limit is [`CandidateFault::Blob`], so it opens 21 like any
//! other bad file. A step needs the lookup only when one of its changes is
//! at the path or under it.
//!
//! # Binding
//!
//! The chain a step is judged with is a [`StepAnchor`]: the effective chain
//! of one store ([`TrustRoot`], read from that store's header, never from a
//! caller's hash) after one engine commit. It is made only by reading that
//! store ([`BoundTxn::before_step`], [`BoundTxn::at_head`],
//! [`BoundTxn::at_commit`], [`read_at_head`], [`read_at_commit`]) or, after
//! a step whose state the transaction has published, by checking that state
//! ([`BoundTxn::after_step`], [`BoundTxn::after_untouched`]): the commit the
//! step made, its first parent, and the stored anchor leaf. A caller never
//! names the commit of the chain it gets. [`TrustRoot::step`] refuses a
//! `StepAnchor` of another store ([`FOREIGN_ANCHOR`]) or of another step
//! than the step's first parent ([`STALE_ANCHOR`]). A transaction is bound
//! to its store's root by [`begin`], so a read inside it cannot take another
//! store's root either. No entry takes a bare chain, a bare genesis, or a
//! bare `gate` root.
//!
//! # One step
//!
//! - the candidate verifies whole from the genesis
//!   ([`verify_anchor_chain`]) and extends `E` (at least as long, and the
//!   same `anchor_id` where `E` ends) → `E` becomes the candidate;
//! - otherwise `E` stays and `TrustBroken` (21) is open. A shorter, forked,
//!   damaged, or missing file never moves `E` back, so a revocation that
//!   entered `E` stays in force;
//! - with `E` empty and no file there is no trust and nothing is broken.
//!
//! The gate view of the step ([`AnchorStep::gate_view`]) is the head of `E`
//! **before** the step: a key the step's own file adds does not count in
//! that step. While `E` is empty it is the candidate's statement 0 alone,
//! when that statement is the genesis anchor.
//!
//! The verdict is a function of `E` and the file only, so a step that does
//! not touch `trust/anchor.vtx` keeps both `E` and the open or closed state
//! of 21; the caller may skip the evaluation for it.
//!
//! # In the store
//!
//! `E` is the `0x01` leaf of the `gate` tree ([`AnchorLeaf`]: the
//! canonical statement bytes, never the file text). Every read verifies the
//! leaf from the genesis anchor of the store it is read from: a leaf of
//! another store, or a damaged one, is [`Error::Tampered`] or
//! [`Error::Corrupt`], never a trust view. There is no process-wide
//! registration. A head read refuses a state that is not at the head commit
//! ([`STALE_ANCHOR`]), so a grade computed after the head moved and before
//! the step's state is written cannot read the previous step's chain.
//! [`AnchorKey`] is what a derived cache keys on: it changes whenever the
//! effective chain changes.

use crate::digest::Hash;
use crate::dump::{self, BadReason};
use crate::error::{Error, Result};
use crate::evidence::{AnchorChain, AnchorStatement, AnchorView, ChainError, verify_anchor_chain};
use crate::gitsrc::{BlobRead, Change, Git, GitError, Oid, TRUST_DIR};
use crate::grade::AnchorInput;
use crate::hashing::{StoreNodes, write_nodes};
use crate::j1_state::{self, AnchorLeaf, J1State, KEY_ANCHOR, Located};
use crate::prolly;
use crate::record::{Field, NONCE_LEN};
use crate::replay;
use crate::storage::{Backend, BackendRead, BackendTxn, ObjKind, ReadStore, Repr, SpaceBudget, WriteClass};
use crate::vtx;

/// Table name in the header of `trust/anchor.vtx`.
pub const ANCHOR_TABLE: &str = "anchor";
/// The one field of a statement record.
pub const STATEMENT_FIELD: &str = "statement";
/// Digits of a statement record id.
pub const ID_DIGITS: usize = 20;
/// Pending kind `TrustBroken`.
pub const TRUST_BROKEN: u8 = 21;
/// The object part of `TrustBroken`.
pub const TRUST_BROKEN_PART: &[u8] = b"anchor";
/// The refusal of a chain that is not the one of the step asked for: a
/// state behind the head, or a step's chain offered to a step whose first
/// parent is another commit.
pub const STALE_ANCHOR: &str = "the anchor chain is not the one of this step's parent commit";
/// The refusal of a chain of another store.
pub const FOREIGN_ANCHOR: &str = "the anchor chain belongs to another store";

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// Whether `e` is the refusal [`STALE_ANCHOR`].
#[must_use]
pub fn is_stale(e: &Error) -> bool {
    matches!(e, Error::Invalid { what } if what == STALE_ANCHOR)
}

/// Whether `e` is the refusal [`FOREIGN_ANCHOR`].
#[must_use]
pub fn is_foreign(e: &Error) -> bool {
    matches!(e, Error::Invalid { what } if what == FOREIGN_ANCHOR)
}

// ---------------------------------------------------------------- the file

/// Why a present `trust/anchor.vtx` is not a candidate chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateFault {
    /// Not a regular file blob (a directory, a link, a submodule), or too
    /// large for the Git source.
    Blob(BadReason),
    /// Not a canonical `.vtx` dump.
    Syntax,
    /// A canonical dump in another layout (module docs).
    Layout,
}

impl CandidateFault {
    /// Stable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            CandidateFault::Blob(_) => "anchor-file-blob",
            CandidateFault::Syntax => "anchor-file-syntax",
            CandidateFault::Layout => "anchor-file-layout",
        }
    }
}

/// What `trust/anchor.vtx` holds after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Candidate {
    /// No entry at the path.
    Absent,
    /// An entry that is not a candidate chain.
    Bad(CandidateFault),
    /// The `CE` bytes of each statement, in seq order.
    Statements(Vec<Vec<u8>>),
}

impl Candidate {
    /// The candidate of the file bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Candidate {
        match parse_anchor_file(bytes) {
            Ok(s) => Candidate::Statements(s),
            Err(f) => Candidate::Bad(f),
        }
    }
}

fn record_id(seq: usize) -> String {
    format!("{seq:020}")
}

/// The statement bytes of a `trust/anchor.vtx` file (module docs). Only
/// the layout is checked here; the chain is verified by
/// [`TrustRoot::step`].
///
/// # Errors
///
/// [`CandidateFault::Syntax`] or [`CandidateFault::Layout`].
pub fn parse_anchor_file(bytes: &[u8]) -> std::result::Result<Vec<Vec<u8>>, CandidateFault> {
    let d = vtx::parse_bytes(bytes).map_err(|_| CandidateFault::Syntax)?;
    if d.table != ANCHOR_TABLE || d.scope != dump::SINGLE_SCOPE {
        return Err(CandidateFault::Layout);
    }
    let mut out = Vec::with_capacity(d.records.len());
    for (i, r) in d.records.iter().enumerate() {
        let vtx::Record::Live { id, fields } = r else {
            return Err(CandidateFault::Layout);
        };
        let [f] = fields.as_slice() else {
            return Err(CandidateFault::Layout);
        };
        if *id != record_id(i) || f.name != STATEMENT_FIELD || f.nonce != [0u8; NONCE_LEN] {
            return Err(CandidateFault::Layout);
        }
        let crate::ce::Value::Bytes(b) = &f.value else {
            return Err(CandidateFault::Layout);
        };
        out.push(b.clone());
    }
    Ok(out)
}

/// The `trust/anchor.vtx` text of `statements` (module docs).
///
/// # Errors
///
/// A statement that does not encode, or [`Error::Invalid`] when the dump
/// cannot be written.
pub fn write_anchor_file(statements: &[AnchorStatement]) -> Result<Vec<u8>> {
    let mut records = Vec::with_capacity(statements.len());
    for (i, s) in statements.iter().enumerate() {
        records.push(vtx::Record::Live {
            id: record_id(i),
            fields: vec![Field {
                name: STATEMENT_FIELD.to_owned(),
                nonce: [0u8; NONCE_LEN],
                value: crate::ce::Value::Bytes(s.encode()?),
            }],
        });
    }
    let d = vtx::Dump {
        table: ANCHOR_TABLE.to_owned(),
        scope: dump::SINGLE_SCOPE.to_owned(),
        records,
    };
    vtx::write(&d)
        .map(String::into_bytes)
        .map_err(|e| Error::invalid(&format!("anchor file: {e}")))
}

/// Whether `path` is `trust/anchor.vtx` or under it.
fn at_anchor_path(path: &[u8]) -> bool {
    let p = dump::TRUST_ANCHOR.as_bytes();
    path == p || (path.starts_with(p) && path.get(p.len()) == Some(&b'/'))
}

/// What `trust/anchor.vtx` holds after the step of `commit`, from that
/// step's changes ([`Git::changes`]); `None` when neither the anchor path
/// nor the type of its containing directory changed.
///
/// # Errors
///
/// A failure of the Git source (missing object, time-out, I/O): nothing was
/// decided.
pub fn candidate_of_changes(git: &mut Git, commit: &Oid, changes: &[Change]) -> std::result::Result<Option<Candidate>, GitError> {
    if changes.iter().any(|c| c.path == TRUST_DIR.as_bytes() || at_anchor_path(&c.path)) {
        return candidate_at(git, commit).map(Some);
    }
    Ok(None)
}

/// What `trust/anchor.vtx` holds in `commit`'s tree.
///
/// # Errors
///
/// As [`candidate_of_changes`]; [`GitError::NotCommit`] for an id that is
/// not a commit.
pub fn candidate_at(git: &mut Git, commit: &Oid) -> std::result::Result<Candidate, GitError> {
    git.read_commit(commit)?;
    if git.path_entry(commit, TRUST_DIR)?.is_some_and(|entry| entry.mode != 0o040000) {
        return Ok(Candidate::Bad(CandidateFault::Blob(BadReason::Mode)));
    }
    let Some(entry) = git.path_entry(commit, dump::TRUST_ANCHOR)? else {
        return Ok(Candidate::Absent);
    };
    if entry.mode == 0o040000 {
        return Ok(Candidate::Bad(CandidateFault::Blob(BadReason::NotBlob)));
    }
    Ok(match git.read_blob(entry.mode, &entry.oid)? {
        BlobRead::Bad(reason) => Candidate::Bad(CandidateFault::Blob(reason)),
        BlobRead::Bytes(bytes) => Candidate::from_bytes(&bytes),
    })
}

// ---------------------------------------------------------------- binding

/// The trust root of one store: its id and its genesis `anchor_id`, both
/// from the store's own header ([`TrustRoot::of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    store: [u8; 16],
    genesis: Hash,
}

impl TrustRoot {
    /// The root of `b`, from its header.
    #[must_use]
    pub fn of(b: &dyn ReadStore) -> TrustRoot {
        let m = b.meta();
        TrustRoot {
            store: m.store_uuid,
            genesis: m.genesis_anchor,
        }
    }

    /// The store id.
    #[must_use]
    pub fn store_uuid(&self) -> [u8; 16] {
        self.store
    }

    /// The genesis `anchor_id`.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.genesis
    }

    /// Judges the step whose first parent is the engine commit `parent`:
    /// `candidate` (the file the step leaves) against `before`, the
    /// effective chain after `parent`.
    ///
    /// # Errors
    ///
    /// [`FOREIGN_ANCHOR`] when `before` is another store's;
    /// [`STALE_ANCHOR`] when it is the chain after another commit.
    pub fn step(&self, before: &StepAnchor, parent: &Hash, candidate: &Candidate) -> Result<AnchorStep> {
        if before.root != *self {
            return Err(Error::invalid(FOREIGN_ANCHOR));
        }
        if before.commit != *parent {
            return Err(Error::invalid(STALE_ANCHOR));
        }
        let (gate, effective, verdict) = judge(&self.genesis, before.chain.as_ref(), candidate);
        Ok(AnchorStep {
            root: *self,
            parent: *parent,
            before: before.chain.clone(),
            effective,
            gate,
            verdict,
        })
    }

    /// Checks that the effective chain of `st`, a state read from `r`,
    /// verifies from this root's genesis (a foreign checkpoint offered to
    /// this store).
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] or [`Error::Corrupt`] for a leaf of another
    /// store or a damaged one; storage errors.
    pub fn check_state(&self, r: &dyn BackendRead, st: &J1State) -> Result<()> {
        read_effective(r, &st.gate, &self.genesis).map(|_| ())
    }
}

/// The effective chain of one store after one engine commit (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepAnchor {
    root: TrustRoot,
    commit: Hash,
    chain: Option<AnchorChain>,
}

impl StepAnchor {
    /// The store's root.
    #[must_use]
    pub fn root(&self) -> &TrustRoot {
        &self.root
    }

    /// The engine commit it is the chain after ([`Hash::ZERO`] before the
    /// first replayed step).
    #[must_use]
    pub fn commit(&self) -> Hash {
        self.commit
    }

    /// The chain; `None` without one.
    #[must_use]
    pub fn chain(&self) -> Option<&AnchorChain> {
        self.chain.as_ref()
    }

    /// The cache key of the chain.
    #[must_use]
    pub fn key(&self) -> AnchorKey {
        AnchorKey::of(&self.root.genesis, self.chain.as_ref())
    }

    /// The chain as grading takes it.
    ///
    /// # Errors
    ///
    /// A statement that does not encode (not for a verified chain).
    pub fn anchor_input(&self) -> Result<Option<AnchorInput>> {
        let Some(c) = &self.chain else { return Ok(None) };
        Ok(Some(AnchorInput {
            genesis: self.root.genesis,
            statements: c.statements().iter().map(AnchorStatement::encode).collect::<Result<_>>()?,
        }))
    }
}

// ---------------------------------------------------------------- one step

/// Why a candidate does not replace the effective chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broken {
    /// No file while an effective chain exists.
    Absent,
    /// The entry is not a candidate chain.
    File(CandidateFault),
    /// The candidate does not verify from the genesis anchor.
    Chain(ChainError),
    /// The candidate is shorter than the effective chain.
    Behind {
        /// Statements in the effective chain.
        effective: usize,
        /// Statements in the candidate.
        candidate: usize,
    },
    /// The candidate has another statement where the two overlap.
    Fork {
        /// The last seq both have.
        seq: u64,
    },
}

impl Broken {
    /// Stable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Broken::Absent => "anchor-absent",
            Broken::File(f) => f.code(),
            Broken::Chain(e) => e.fault.code(),
            Broken::Behind { .. } => "anchor-behind",
            Broken::Fork { .. } => "anchor-mismatch",
        }
    }
}

/// The outcome of one step for the anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No effective chain and no file: no trust, `TrustBroken` closed.
    NoTrust,
    /// The candidate is the effective chain: `TrustBroken` closed.
    Unchanged,
    /// The candidate extends the effective chain and replaces it:
    /// `TrustBroken` closed.
    Extended,
    /// The effective chain stays: `TrustBroken` open.
    Broken(Broken),
}

/// Whether `candidate` (verified) extends `effective`: at least as long, and
/// the same `anchor_id` at the last seq both have.
///
/// # Errors
///
/// [`Broken::Behind`] or [`Broken::Fork`].
pub fn extends(effective: &AnchorChain, candidate: &AnchorChain) -> std::result::Result<(), Broken> {
    if candidate.len() < effective.len() {
        return Err(Broken::Behind {
            effective: effective.len(),
            candidate: candidate.len(),
        });
    }
    let n = effective.len().min(candidate.len());
    let seq = u64::try_from(n.saturating_sub(1)).unwrap_or(u64::MAX);
    if candidate.id(seq) != effective.id(seq) {
        return Err(Broken::Fork { seq });
    }
    Ok(())
}

fn judge(
    genesis: &Hash,
    before: Option<&AnchorChain>,
    candidate: &Candidate,
) -> (Option<AnchorView>, Option<AnchorChain>, Verdict) {
    let gate = match before {
        Some(e) => Some(e.latest()),
        None => match candidate {
            Candidate::Statements(s) => s
                .first()
                .and_then(|first| crate::evidence::decode_anchor_chain(&[first.as_slice()], genesis, None).ok())
                .map(|c| c.latest()),
            _ => None,
        },
    };
    let judged: std::result::Result<Option<AnchorChain>, Broken> = match (candidate, before) {
        (Candidate::Absent, None) => Ok(None),
        (Candidate::Absent, Some(_)) => Err(Broken::Absent),
        (Candidate::Bad(f), _) => Err(Broken::File(f.clone())),
        (Candidate::Statements(s), _) => {
            let parts: Vec<&[u8]> = s.iter().map(Vec::as_slice).collect();
            match crate::evidence::decode_anchor_chain(&parts, genesis, None) {
                Err(e) => Err(Broken::Chain(e)),
                Ok(c) => match before {
                    None => Ok(Some(c)),
                    Some(e) => extends(e, &c).map(|()| Some(c)),
                },
            }
        }
    };
    let (effective, verdict) = match judged {
        Ok(None) => (before.cloned(), Verdict::NoTrust),
        Ok(Some(c)) => {
            let same = before.is_some_and(|e| e.head() == c.head());
            (Some(c), if same { Verdict::Unchanged } else { Verdict::Extended })
        }
        Err(b) => (before.cloned(), Verdict::Broken(b)),
    };
    (gate, effective, verdict)
}

/// One step of the anchor (module docs), from [`TrustRoot::step`].
#[derive(Clone, Debug)]
pub struct AnchorStep {
    root: TrustRoot,
    parent: Hash,
    before: Option<AnchorChain>,
    effective: Option<AnchorChain>,
    gate: Option<AnchorView>,
    verdict: Verdict,
}

impl AnchorStep {
    /// The anchor keys this step is judged with: the effective chain before
    /// the step (module docs). `None` when there is none.
    #[must_use]
    pub fn gate_view(&self) -> Option<&AnchorView> {
        self.gate.as_ref()
    }

    /// The effective chain before the step.
    #[must_use]
    pub fn before(&self) -> Option<&AnchorChain> {
        self.before.as_ref()
    }

    /// The effective chain after the step: what the `0x01` leaf holds.
    #[must_use]
    pub fn effective(&self) -> Option<&AnchorChain> {
        self.effective.as_ref()
    }

    /// The verdict.
    #[must_use]
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// Whether `TrustBroken` (21) is open after the step.
    #[must_use]
    pub fn trust_broken(&self) -> bool {
        matches!(self.verdict, Verdict::Broken(_))
    }

    /// Whether the `0x01` leaf changes.
    #[must_use]
    pub fn changed(&self) -> bool {
        matches!(self.verdict, Verdict::Extended)
    }

    /// The first-parent engine commit the step was judged after.
    #[must_use]
    pub fn parent(&self) -> Hash {
        self.parent
    }

    /// The effective chain after this step, as the step that follows it
    /// takes it: `commit` is the engine commit this step made. Only
    /// [`BoundTxn::after_step`] calls it, with the commit of the state the
    /// transaction published.
    #[must_use]
    pub(crate) fn next(&self, commit: &Hash) -> StepAnchor {
        StepAnchor {
            root: self.root,
            commit: *commit,
            chain: self.effective.clone(),
        }
    }
}

// ---------------------------------------------------------------- the cache key

/// What a cache derived from the effective chain keys on: the store's
/// genesis and the `anchor_id` the effective chain ends at
/// ([`StepAnchor::key`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnchorKey {
    genesis: Hash,
    head: Option<(u64, Hash)>,
}

impl AnchorKey {
    fn of(genesis: &Hash, chain: Option<&AnchorChain>) -> AnchorKey {
        AnchorKey {
            genesis: *genesis,
            head: chain.map(AnchorChain::head),
        }
    }

    /// The genesis `anchor_id` of the store.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.genesis
    }

    /// `(seq, anchor_id)` of the head of the effective chain.
    #[must_use]
    pub fn head(&self) -> Option<(u64, Hash)> {
        self.head
    }
}

// ---------------------------------------------------------------- the store

/// The effective chain in the `gate` tree at `gate`, verified from
/// `genesis`; `None` when the tree has no anchor leaf.
fn read_effective(r: &dyn BackendRead, gate: &Hash, genesis: &Hash) -> Result<Option<AnchorChain>> {
    if *gate == prolly::empty_root() {
        return Ok(None);
    }
    let Some(v) = prolly::get(&StoreNodes(r), gate, &[KEY_ANCHOR])? else {
        return Ok(None);
    };
    let bytes = match r.object(&v)? {
        Some(o) if o.kind == ObjKind::BLOB && o.repr == Repr::Full => o.bytes.into_owned(),
        Some(_) => return Err(corrupt("the anchor leaf value is not a blob")),
        None => return Err(corrupt("the anchor leaf value is missing")),
    };
    let leaf = AnchorLeaf::decode(&bytes)?;
    verify_anchor_chain(leaf.statements(), genesis, None).map(Some).map_err(|_| Error::Tampered {
        what: "the stored anchor chain does not verify from this store's genesis anchor",
    })
}

fn pending_bytes(r: &dyn BackendRead, h: &Hash) -> Result<Vec<u8>> {
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
        Some(_) => Err(corrupt("object is not a replay object")),
        None => Err(Error::NotFound),
    }
}

fn checkpoint_for(r: &dyn BackendRead, pointer: &Hash, commit: &Hash) -> Result<Option<J1State>> {
    let (_, roots) = replay::decode_pointer(&pending_bytes(r, pointer)?)?;
    if roots.checkpoints == prolly::empty_root() {
        return Ok(None);
    }
    let Some(entry) = prolly::get(&StoreNodes(r), &roots.checkpoints, &commit.0)? else {
        return Ok(None);
    };
    let (state, at) = j1_state::checkpoint_state(r, &pending_bytes(r, &entry)?)?;
    if at != *commit || state.commit != *commit {
        return Err(corrupt("a checkpoint entry is under another commit"));
    }
    Ok(Some(state))
}

/// The J1 state of the engine commit `commit`: the current state when it is
/// at `commit`, else the checkpoint of `commit`.
fn state_for_commit(r: &dyn BackendRead, commit: &Hash) -> Result<Option<J1State>> {
    let pointer = match j1_state::locate(r)? {
        Located::Legacy { .. } => return Err(j1_state::legacy_error()),
        Located::Unreplayed { pointer } => pointer,
        Located::Current { state, pointer } => {
            let st = J1State::decode(&pending_bytes(r, &state)?)?;
            if st.commit == *commit {
                return Ok(Some(st));
            }
            pointer
        }
    };
    match pointer {
        Some(p) => checkpoint_for(r, &p, commit),
        None => Ok(None),
    }
}

fn anchor_of(root: &TrustRoot, r: &dyn BackendRead, st: &J1State) -> Result<StepAnchor> {
    Ok(StepAnchor {
        root: *root,
        commit: st.commit,
        chain: read_effective(r, &st.gate, &root.genesis)?,
    })
}

fn current(root: &TrustRoot, r: &dyn BackendRead) -> Result<StepAnchor> {
    match j1_state::read_state(r)? {
        None => Ok(StepAnchor {
            root: *root,
            commit: Hash::ZERO,
            chain: None,
        }),
        Some(st) => anchor_of(root, r, &st),
    }
}

fn at_head_in(root: &TrustRoot, r: &dyn BackendRead) -> Result<StepAnchor> {
    let a = current(root, r)?;
    if a.commit != r.head().commit {
        return Err(Error::invalid(STALE_ANCHOR));
    }
    Ok(a)
}

fn at_commit_in(root: &TrustRoot, r: &dyn BackendRead, commit: &Hash) -> Result<StepAnchor> {
    let st = state_for_commit(r, commit)?.ok_or(Error::NotFound)?;
    anchor_of(root, r, &st)
}

/// Whether `ancestor` is on the first-parent chain of `head`. With `index`
/// the history tables answer when they describe `head`; otherwise the chain
/// is walked down to `ancestor`'s time (times rise along first parents).
fn on_chain(r: &dyn BackendRead, ancestor: &Hash, head: &Hash, index: bool) -> Result<bool> {
    let at = crate::commit::read_commit(r, ancestor)?.time_ms;
    if index && crate::history::tip(r)?.map(|t| t.commit) == Some(*head) {
        let Some(seq) = crate::history::seq_at_time(r, at)? else { return Ok(false) };
        return Ok(crate::history::commit_at(r, seq)?.map(|e| e.commit) == Some(*ancestor));
    }
    let mut c = *head;
    loop {
        if c == *ancestor {
            return Ok(true);
        }
        let cm = crate::commit::read_commit(r, &c)?;
        if cm.time_ms <= at {
            return Ok(false);
        }
        match cm.parents.first() {
            Some(p) => c = *p,
            None => return Ok(false),
        }
    }
}

/// The J1 state that holds the trust of `r`'s head: the state of the head
/// commit (current, or its checkpoint), or `main`'s state when `main` is a
/// first-parent ancestor of the head (commits made locally on top of `main`
/// never change the trust input). `None` when there is none: a replayed
/// commit with no state kept, a store never replayed, or a state replayed
/// under other rules.
fn state_of_head(r: &dyn BackendRead, index: bool) -> Result<Option<J1State>> {
    let head = r.head().commit;
    if head == Hash::ZERO {
        return Ok(None);
    }
    let (current, pointer) = match j1_state::locate(r)? {
        Located::Legacy { .. } => return Ok(None),
        Located::Unreplayed { pointer } => (None, pointer),
        Located::Current { state, pointer } => (Some(J1State::decode(&pending_bytes(r, &state)?)?), pointer),
    };
    if let Some(st) = current.as_ref().filter(|st| st.commit == head) {
        return Ok(Some(st.clone()));
    }
    if let Some(p) = pointer {
        match checkpoint_for(r, &p, &head) {
            Ok(Some(st)) => return Ok(Some(st)),
            Ok(None) => {}
            Err(e) if j1_state::is_rebuild_from_git(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    let Some(st) = current else { return Ok(None) };
    if r.local().refs.get(crate::commit::MAIN) == Some(&st.commit) && on_chain(r, &st.commit, &head, index)? {
        Ok(Some(st))
    } else {
        Ok(None)
    }
}

/// The effective chain grading uses for the head of `r`: the
/// anchor leaf of the state that holds the head's trust
/// ([`state_of_head`]), never another step's; `None` without one (the
/// grade is then `TrustUnavailable`). `genesis` is the store's genesis when
/// the caller has it ([`crate::grade::GradeBuilder`]); without it the
/// view's store header gives it ([`BackendRead::genesis_anchor`]), never the
/// leaf's own statement 0: a leaf of another genesis does not verify
/// and grades `TrustUnavailable`. A view without a header genesis has no
/// trusted chain. With `index`, the history tables (in line with the head)
/// answer whether `main` is an ancestor.
///
/// # Errors
///
/// [`Error::Corrupt`] for a damaged state or leaf; storage errors.
pub(crate) fn grading_input(r: &dyn BackendRead, genesis: Option<&Hash>, index: bool) -> Result<Option<AnchorInput>> {
    let Some(genesis) = genesis.copied().or_else(|| r.genesis_anchor()) else { return Ok(None) };
    let Some(st) = state_of_head(r, index)? else { return Ok(None) };
    if st.gate == prolly::empty_root() {
        return Ok(None);
    }
    let Some(v) = prolly::get(&StoreNodes(r), &st.gate, &[KEY_ANCHOR])? else { return Ok(None) };
    let bytes = match r.object(&v)? {
        Some(o) if o.kind == ObjKind::BLOB && o.repr == Repr::Full => o.bytes.into_owned(),
        Some(_) => return Err(corrupt("the anchor leaf value is not a blob")),
        None => return Err(corrupt("the anchor leaf value is missing")),
    };
    let leaf = AnchorLeaf::decode(&bytes)?;
    let statements: Vec<Vec<u8>> = leaf.statements().iter().map(AnchorStatement::encode).collect::<Result<_>>()?;
    Ok(Some(AnchorInput { genesis, statements }))
}

/// The effective chain of `b`'s head, from `b`'s own header; no chain for a
/// store never replayed.
///
/// # Errors
///
/// [`STALE_ANCHOR`] when the replay state is not at the head commit;
/// storage errors; [`Error::Corrupt`] or [`Error::Tampered`] for a leaf
/// that is not canonical or does not verify from the store's genesis.
pub fn read_at_head(b: &dyn ReadStore) -> Result<StepAnchor> {
    let root = TrustRoot::of(b);
    let s = b.snapshot()?;
    at_head_in(&root, &*s)
}

/// The effective chain of `b` after the engine commit `commit` (its own
/// state or its checkpoint, never another), from `b`'s own header.
///
/// # Errors
///
/// [`Error::NotFound`] when no state of `commit` is kept; otherwise as
/// [`read_at_head`].
pub fn read_at_commit(b: &dyn ReadStore, commit: &Hash) -> Result<StepAnchor> {
    let root = TrustRoot::of(b);
    let s = b.snapshot()?;
    at_commit_in(&root, &*s, commit)
}

raw_pub! {
/// A write transaction bound to its store's [`TrustRoot`] ([`begin`]). It
/// derefs to the transaction for every other use. Public with `raw` only.
pub struct BoundTxn<'a> {
    root: TrustRoot,
    txn: Box<dyn BackendTxn + 'a>,
}
}

raw_pub! {
/// Begins a write transaction on `b` bound to `b`'s root. Public with
/// `raw` only.
///
/// # Errors
///
/// As [`Backend::begin`].
pub fn begin<'a>(b: &'a mut dyn Backend, class: WriteClass, budget: SpaceBudget) -> Result<BoundTxn<'a>> {
    let root = TrustRoot::of(&*b);
    let txn = b.begin(class, budget)?;
    Ok(BoundTxn { root, txn })
}
}

impl<'a> std::ops::Deref for BoundTxn<'a> {
    type Target = dyn BackendTxn + 'a;

    fn deref(&self) -> &Self::Target {
        &*self.txn
    }
}

impl std::ops::DerefMut for BoundTxn<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.txn
    }
}

#[cfg_attr(not(feature = "raw"), allow(dead_code))]
impl<'a> BoundTxn<'a> {
    /// The store's root.
    #[must_use]
    pub fn root(&self) -> &TrustRoot {
        &self.root
    }

    /// The transaction, to commit it.
    #[must_use]
    pub fn into_inner(self) -> Box<dyn BackendTxn + 'a> {
        self.txn
    }

    /// The effective chain of the state this transaction sees now: before a
    /// replay batch, the chain after its last replayed commit (no chain and
    /// [`Hash::ZERO`] for a store never replayed).
    ///
    /// # Errors
    ///
    /// As [`read_at_head`], without the head check.
    pub fn before_step(&self) -> Result<StepAnchor> {
        current(&self.root, &*self.txn)
    }

    /// The effective chain of the transaction's head ([`read_at_head`]).
    ///
    /// # Errors
    ///
    /// As [`read_at_head`].
    pub fn at_head(&self) -> Result<StepAnchor> {
        at_head_in(&self.root, &*self.txn)
    }

    /// The effective chain after `commit` ([`read_at_commit`]).
    ///
    /// # Errors
    ///
    /// As [`read_at_commit`].
    pub fn at_commit(&self, commit: &Hash) -> Result<StepAnchor> {
        at_commit_in(&self.root, &*self.txn, commit)
    }

    /// The effective chain after `step`, read back from the state this
    /// transaction's pending set names now: that state's commit must have
    /// the step's parent as its first parent, and its anchor leaf must be
    /// the step's effective chain. The step that follows takes the result.
    ///
    /// # Errors
    ///
    /// [`FOREIGN_ANCHOR`] for a step of another store; [`STALE_ANCHOR`]
    /// when the published state is not the one of this step; storage
    /// errors.
    pub fn after_step(&self, step: &AnchorStep) -> Result<StepAnchor> {
        if step.root != self.root {
            return Err(Error::invalid(FOREIGN_ANCHOR));
        }
        let st = self.published(&step.parent, step.effective.as_ref())?;
        Ok(step.next(&st.commit))
    }

    /// [`BoundTxn::after_step`] for a step that did not touch
    /// `trust/anchor.vtx`: the chain `before` stays.
    ///
    /// # Errors
    ///
    /// As [`BoundTxn::after_step`].
    pub fn after_untouched(&self, before: &StepAnchor) -> Result<StepAnchor> {
        if before.root != self.root {
            return Err(Error::invalid(FOREIGN_ANCHOR));
        }
        let st = self.published(&before.commit, before.chain.as_ref())?;
        Ok(StepAnchor {
            root: self.root,
            commit: st.commit,
            chain: before.chain.clone(),
        })
    }

    /// The published state, checked against the parent and the chain.
    fn published(&self, parent: &Hash, chain: Option<&AnchorChain>) -> Result<J1State> {
        let r: &dyn BackendRead = &*self.txn;
        let st = j1_state::read_state(r)?.ok_or_else(|| Error::invalid(STALE_ANCHOR))?;
        let c = crate::commit::read_commit(r, &st.commit)?;
        if c.parents.first().copied().unwrap_or(Hash::ZERO) != *parent {
            return Err(Error::invalid(STALE_ANCHOR));
        }
        let leaf = if st.gate == prolly::empty_root() {
            None
        } else {
            prolly::get(&StoreNodes(r), &st.gate, &[KEY_ANCHOR])?
        };
        let want = match chain {
            Some(c) => Some(crate::hashing::object_hash(
                ObjKind::BLOB.0,
                &AnchorLeaf::new(c.statements().to_vec())?.encode(),
            )),
            None => None,
        };
        if leaf != want {
            return Err(Error::invalid(STALE_ANCHOR));
        }
        Ok(st)
    }

    /// Writes the effective chain after `step` as the anchor leaf of the
    /// `gate` tree at `gate` and returns the new root; the tree is left as
    /// it is when there is no chain.
    ///
    /// # Errors
    ///
    /// [`FOREIGN_ANCHOR`] for a step of another store; storage errors.
    pub fn write_leaf(&mut self, gate: &Hash, step: &AnchorStep) -> Result<Hash> {
        if step.root != self.root {
            return Err(Error::invalid(FOREIGN_ANCHOR));
        }
        let Some(chain) = &step.effective else { return Ok(*gate) };
        let blob = AnchorLeaf::new(chain.statements().to_vec())?.encode();
        let txn = &mut *self.txn;
        let v = txn.put_object(ObjKind::BLOB, &blob)?;
        let mut edits = std::collections::BTreeMap::new();
        edits.insert(vec![KEY_ANCHOR], Some(v));
        let up = prolly::apply(&StoreNodes(&*txn), gate, &edits)?;
        write_nodes(txn, &up.nodes)?;
        Ok(up.root)
    }
}
