// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git file source: reads dump files out of a local Git repository through
//! the `git` program, for replay and snapshots.
//!
//! # Rules
//!
//! - A revision is resolved once to a full commit object id ([`Oid`]);
//!   everything after uses ids only. The object format (SHA-1, 20 bytes;
//!   SHA-256, 32 bytes) is read when the repository is opened.
//! - Parents and committer time come from the **raw commit object**, never
//!   from `rev-list --parents`: a shallow clone shows its boundary commits
//!   without parents, but their raw objects still name them, so walking
//!   past the boundary reports [`GitError::Missing`] instead of treating
//!   the boundary as a root. An unparsable committer time reads as 0.
//! - Changes of one commit come from `diff-tree -r -z --raw --no-renames
//!   --full-index` against its first parent, or against the empty tree
//!   when the raw object has no parent; a rename is a delete plus an add.
//! - Contents come from one long-lived `cat-file --batch-command` process:
//!   type and size first (`info`), then the bytes (`contents`) only for a
//!   blob within [`MAX_BLOB_BYTES`]. These are raw blobs: no work tree, no
//!   filter, no text conversion.
//! - Every path read ends in one of three results: absent from the tree
//!   ([`FileRead::Absent`]); present but unusable, by mode, type, size,
//!   path, or content ([`FileRead::Bad`]); or a source failure — missing
//!   object, time-out, I/O — returned as [`GitError`]. The first two are
//!   replay events; the third stops the batch and changes nothing.
//! - Replace refs are off (`--no-replace-objects`,
//!   `GIT_NO_REPLACE_OBJECTS=1`), every transport is refused
//!   (`GIT_ALLOW_PROTOCOL`, so a partial clone's missing object is an error
//!   and is never fetched, whatever `.git/config` allows), user and system
//!   configuration are not read, pathspecs are literal, and the
//!   environment variables that redirect a repository are removed
//!   (`command_for`). Every command has a time limit and an output limit.
//! - `trust/anchor.vtx` changes are listed ([`Change::is_trust`]) but are a
//!   trust input, read with [`Git::read_blob`]; they never enter a data
//!   root. [`Git::changes_read`] leaves them out of the data files and keeps
//!   each step's whole list for [`Git::step_changes`], which replay reads
//!   the step's anchor file from.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::dump::{self, BadReason, ParsedFile};

/// Default time limit of one Git command or one batch request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest blob read; equal to the dump parser's input limit.
pub const MAX_BLOB_BYTES: u64 = dump::MAX_FILE_BYTES as u64;
/// Largest commit object read.
pub const MAX_COMMIT_BYTES: u64 = 16 << 20;
/// Default output limit of one non-batch command.
pub const DEFAULT_MAX_OUTPUT: usize = 256 << 20;
/// Top-level directory of the trust input.
pub const TRUST_DIR: &str = "trust";

const MAX_STDERR: usize = 64 << 10;
const CHUNK: usize = 64 << 10;

#[cfg(unix)]
const NULL_DEVICE: &str = "/dev/null";
#[cfg(not(unix))]
const NULL_DEVICE: &str = "NUL";

/// Environment variables removed before running `git`: they would point
/// it at another repository, object store, or configuration.
const REMOVED_ENV: [&str; 14] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_EXTERNAL_DIFF",
];

/// Why reading from Git failed. Nothing was decided from a failed read.
#[derive(Debug)]
pub enum GitError {
    /// An object the history names is not in the repository (shallow
    /// boundary, partial clone, damage).
    Missing {
        /// Hex object id.
        oid: String,
    },
    /// A revision did not resolve to a commit.
    BadRevision {
        /// The revision text.
        rev: String,
    },
    /// An object that must be a commit is not one.
    NotCommit {
        /// Hex object id.
        oid: String,
    },
    /// A command or request ran past its time limit; the process was killed.
    Timeout {
        /// Which command.
        what: &'static str,
    },
    /// Output passed its limit; the process was killed.
    Limit {
        /// Which limit.
        what: &'static str,
        /// The limit in bytes.
        max: u64,
    },
    /// Starting `git` or talking to it failed.
    Io(io::Error),
    /// `git` exited with an error.
    Failed {
        /// Which command.
        what: &'static str,
        /// Exit code, when it exited normally.
        status: Option<i32>,
        /// Reserved for compatibility. Git source errors leave this empty.
        stderr: String,
    },
    /// `git` wrote something this module does not understand.
    Protocol {
        /// What was wrong.
        what: String,
    },
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { oid } => write!(f, "git object {oid} is missing"),
            Self::BadRevision { .. } => f.write_str("git revision does not name a commit"),
            Self::NotCommit { oid } => write!(f, "git object {oid} is not a commit"),
            Self::Timeout { what } => write!(f, "git {what} timed out"),
            Self::Limit { what, max } => write!(f, "git {what} exceeds {max} bytes"),
            Self::Io(e) => write!(f, "git i/o: {e}"),
            Self::Failed { what, status, .. } => write!(f, "git {what} failed ({status:?})"),
            Self::Protocol { what } => write!(f, "unexpected git output: {what}"),
        }
    }
}

impl GitError {
    /// Whether this is a failure of the Git source itself (`git` missing or
    /// not started, a time-out, an output limit, an error exit, output this
    /// module does not understand, an object the history names but the
    /// repository lacks) rather than an answer about the input: only
    /// [`GitError::BadRevision`] and [`GitError::NotCommit`] are answers.
    /// A fault decides nothing; callers report it as a failure to run, never
    /// as a refusal or an invalid input.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        !matches!(self, Self::BadRevision { .. } | Self::NotCommit { .. })
    }
}

impl std::error::Error for GitError {}

impl From<io::Error> for GitError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.raw_os_error().map_or_else(|| e.kind().into(), io::Error::from_raw_os_error))
    }
}

impl From<GitError> for crate::error::Error {
    fn from(e: GitError) -> Self {
        match e {
            GitError::Missing { .. } => Self::NotFound,
            GitError::Limit { what, max } => Self::Limit { what, max },
            GitError::Io(e) => Self::Io(e),
            GitError::Timeout { what } => {
                Self::Io(io::Error::new(io::ErrorKind::TimedOut, format!("git {what} timed out")))
            }
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

type GitResult<T> = std::result::Result<T, GitError>;

fn protocol(what: impl Into<String>) -> GitError {
    GitError::Protocol { what: what.into() }
}

/// Object format of a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectFormat {
    /// SHA-1, 20-byte ids.
    Sha1,
    /// SHA-256, 32-byte ids.
    Sha256,
}

impl ObjectFormat {
    /// Bytes in an object id.
    #[must_use]
    pub fn id_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    /// The name Git uses.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

/// A full Git object id.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(Vec<u8>);

impl Oid {
    /// From 40 or 64 lower-case hex digits.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Oid> {
        if s.len() != 40 && s.len() != 64 {
            return None;
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        for pair in s.as_bytes().chunks(2) {
            let hi = hex_digit(*pair.first()?)?;
            let lo = hex_digit(*pair.get(1)?)?;
            out.push((hi << 4) | lo);
        }
        Some(Oid(out))
    }

    /// From 20 or 32 raw bytes.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Oid> {
        (b.len() == 20 || b.len() == 32).then(|| Oid(b.to_vec()))
    }

    /// Raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Lower-case hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(self.0.len() * 2);
        for b in &self.0 {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 15)]));
        }
        s
    }

    /// Whether every byte is zero (Git's "no object").
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({})", self.to_hex())
    }
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// A commit as its raw object says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawCommit {
    /// The commit.
    pub oid: Oid,
    /// Its tree.
    pub tree: Oid,
    /// Parents in their original order.
    pub parents: Vec<Oid>,
    /// Committer time in seconds; 0 when it does not parse.
    pub committer_secs: i64,
}

/// One changed path of a commit against its first parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Path bytes, `/`-separated, relative to the repository root.
    pub path: Vec<u8>,
    /// Mode before (0 when added).
    pub old_mode: u32,
    /// Mode after (0 when deleted).
    pub new_mode: u32,
    /// Object before (zero when added).
    pub old_oid: Oid,
    /// Object after (zero when deleted).
    pub new_oid: Oid,
    /// Git status letter: `A`, `D`, `M`, `T`, ...
    pub status: u8,
}

impl Change {
    /// The path as text, when it is UTF-8.
    #[must_use]
    pub fn path_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.path).ok()
    }

    /// Whether the path is deleted by this commit.
    #[must_use]
    pub fn is_delete(&self) -> bool {
        self.new_mode == 0
    }

    /// Whether the path is `trust` itself or a trust input under it.
    #[must_use]
    pub fn is_trust(&self) -> bool {
        in_dir(&self.path, TRUST_DIR)
    }
}

fn in_dir(path: &[u8], dir: &str) -> bool {
    path.strip_prefix(dir.as_bytes()).is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

fn managed_leaf(c: &Change) -> bool {
    // Exact anchor-path tree entries matter even if the tree has no leaves.
    c.path == dump::TRUST_ANCHOR.as_bytes()
        || ((in_dir(&c.path, dump::DB_DIR) || c.is_trust()) && [c.old_mode, c.new_mode].iter().any(|&mode| mode != 0 && mode != 0o040000))
}

/// One entry of a tree listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    /// Path bytes.
    pub path: Vec<u8>,
    /// Mode.
    pub mode: u32,
    /// Object type (`blob`, `tree`, `commit`).
    pub kind: String,
    /// Object id.
    pub oid: Oid,
}

/// A blob read by mode and id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobRead {
    /// Present but not usable: wrong mode, not a blob, or too large.
    Bad(BadReason),
    /// The raw bytes.
    Bytes(Vec<u8>),
}

/// What a dump path holds in one commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileRead {
    /// The tree has no such path.
    Absent,
    /// Present but unusable.
    Bad {
        /// Why.
        reason: BadReason,
    },
    /// A usable dump file.
    Usable(ParsedFile),
}

// ---------------------------------------------------------------- processes

struct Collected {
    bytes: Vec<u8>,
}

fn collect(mut src: impl Read + Send + 'static, cap: usize, over: Arc<AtomicBool>) -> JoinHandle<io::Result<Collected>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut chunk = vec![0u8; CHUNK];
        loop {
            let n = src.read(&mut chunk)?;
            if n == 0 {
                return Ok(Collected { bytes });
            }
            if bytes.len() + n > cap {
                over.store(true, Ordering::SeqCst);
                return Ok(Collected { bytes });
            }
            bytes.extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
    })
}

fn wait_until(child: &mut Child, deadline: Instant, over: &AtomicBool) -> GitResult<Option<ExitStatus>> {
    let mut pause = Duration::from_micros(100);
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(Some(st));
        }
        if over.load(Ordering::SeqCst) || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(5));
    }
}

fn joined(h: JoinHandle<io::Result<Collected>>) -> GitResult<Vec<u8>> {
    match h.join() {
        Ok(r) => Ok(r?.bytes),
        Err(_) => Err(protocol("output reader panicked")),
    }
}

/// The time limit and the standard-output limit of one command.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) timeout: Duration,
    pub(crate) max_output: usize,
}

/// `program` run on `repo` with the settings of every Git command of the
/// engine: replace refs off, no user or system configuration, literal
/// pathspecs, the variables that redirect a repository removed, and no
/// transport at all. `GIT_NO_LAZY_FETCH` stops lazy fetch only in Git
/// 2.45 or newer, or in a release with the May 2024 security fixes;
/// `GIT_ALLOW_PROTOCOL` set to a name no transport has refuses every
/// transport (Git 2.12 or newer), whatever `.git/config` allows, so a
/// partial clone's missing object is an error and a configured `ext::`
/// remote never runs. Reading local objects needs no transport.
pub(crate) fn command_for(program: &std::ffi::OsStr, repo: &Path) -> Command {
    let mut c = Command::new(program);
    c.arg("--no-replace-objects").arg("-C").arg(repo);
    for k in REMOVED_ENV {
        c.env_remove(k);
    }
    c.env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C");
    c
}

/// Runs `c` with `input` on standard input (written by a thread, so a large
/// output cannot dead-lock against it): its exit status, standard output,
/// and up to 64 KiB of standard error. Killed and an error past `limits`.
pub(crate) fn run_limited(mut c: Command, what: &'static str, input: Option<Vec<u8>>, limits: Limits) -> GitResult<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut child = c
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(input) = input {
        let mut stdin = child.stdin.take().ok_or_else(|| protocol("no stdin"))?;
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let over = Arc::new(AtomicBool::new(false));
    let out = collect(child.stdout.take().ok_or_else(|| protocol("no stdout"))?, limits.max_output, Arc::clone(&over));
    let err = collect(child.stderr.take().ok_or_else(|| protocol("no stderr"))?, MAX_STDERR, Arc::new(AtomicBool::new(false)));
    let status = wait_until(&mut child, Instant::now() + limits.timeout, &over)?;
    let out = joined(out)?;
    let err = joined(err)?;
    if over.load(Ordering::SeqCst) {
        return Err(GitError::Limit {
            what,
            max: limits.max_output as u64,
        });
    }
    let Some(status) = status else {
        return Err(GitError::Timeout { what });
    };
    Ok((status, out, err))
}

// ---------------------------------------------------------------- batch

struct Batch {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<io::Result<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
    timeout: Duration,
}

impl Batch {
    fn request(&mut self, line: &str) -> GitResult<()> {
        let stdin = self.stdin.as_mut().ok_or_else(|| protocol("cat-file is closed"))?;
        stdin.write_all(line.as_bytes())?;
        stdin.flush()?;
        Ok(())
    }

    fn fill(&mut self, deadline: Instant) -> GitResult<()> {
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(left) {
            Ok(Ok(chunk)) => {
                self.buf.extend_from_slice(&chunk);
                Ok(())
            }
            Ok(Err(e)) => Err(e.into()),
            Err(RecvTimeoutError::Timeout) => {
                self.stop();
                Err(GitError::Timeout { what: "cat-file" })
            }
            Err(RecvTimeoutError::Disconnected) => Err(protocol("cat-file exited")),
        }
    }

    fn line(&mut self, deadline: Instant) -> GitResult<String> {
        loop {
            let rest = self.buf.get(self.pos..).unwrap_or_default();
            if let Some(i) = rest.iter().position(|b| *b == b'\n') {
                let text = std::str::from_utf8(rest.get(..i).unwrap_or_default())
                    .map_err(|_| protocol("cat-file header is not text"))?
                    .to_owned();
                self.pos += i + 1;
                return Ok(text);
            }
            if rest.len() > 4096 {
                return Err(protocol("cat-file header line is too long"));
            }
            self.fill(deadline)?;
        }
    }

    fn take(&mut self, n: usize, deadline: Instant) -> GitResult<Vec<u8>> {
        while self.buf.len() - self.pos < n {
            self.fill(deadline)?;
        }
        let out = self.buf.get(self.pos..self.pos + n).unwrap_or_default().to_vec();
        self.pos += n;
        Ok(out)
    }

    /// `(type, size)`, or `None` when the object is missing.
    fn info(&mut self, oid: &Oid) -> GitResult<Option<(String, u64)>> {
        let hex = oid.to_hex();
        self.request(&format!("info {hex}\n"))?;
        let deadline = Instant::now() + self.timeout;
        let line = self.line(deadline)?;
        parse_info(&line, &hex)
    }

    fn contents(&mut self, oid: &Oid, kind: &str, size: u64) -> GitResult<Vec<u8>> {
        let hex = oid.to_hex();
        self.request(&format!("contents {hex}\n"))?;
        let deadline = Instant::now() + self.timeout;
        let line = self.line(deadline)?;
        match parse_info(&line, &hex)? {
            Some((k, s)) if k == kind && s == size => {}
            Some(_) => return Err(protocol("object changed between info and contents")),
            None => return Err(GitError::Missing { oid: hex }),
        }
        let n = usize::try_from(size).map_err(|_| protocol("object size"))?;
        let bytes = self.take(n, deadline)?;
        if self.take(1, deadline)? != b"\n" {
            return Err(protocol("cat-file contents not followed by a newline"));
        }
        Ok(bytes)
    }

    fn stop(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.stop();
    }
}

fn parse_info(line: &str, hex: &str) -> GitResult<Option<(String, u64)>> {
    let mut parts = line.split(' ');
    if parts.next() != Some(hex) {
        return Err(protocol("cat-file object id does not match the request"));
    }
    match (parts.next(), parts.next(), parts.next()) {
        (Some("missing"), None, None) => Ok(None),
        (Some(kind), Some(size), None) => {
            let size = size.parse().map_err(|_| protocol("cat-file size"))?;
            Ok(Some((kind.to_owned(), size)))
        }
        _ => Err(protocol("cat-file object header")),
    }
}

// ---------------------------------------------------------------- repository

/// A local repository read through `git`.
pub struct Git {
    repo: PathBuf,
    program: OsString,
    timeout: Duration,
    max_output: usize,
    format: ObjectFormat,
    empty_tree: Oid,
    batch: Option<Batch>,
    /// Changes read ahead by [`Git::prefetch_changes`], by commit id.
    prefetched: std::collections::HashMap<Vec<u8>, Vec<Change>>,
    /// Commit ids of the last [`Git::prefetch_changes`], in chain order.
    prefetch_order: Vec<Vec<u8>>,
    /// The chain of the last [`Git::prefetch_changes`] and how much of it
    /// has been read: the rest is read one batch at a time.
    prefetch_chain: Vec<RawCommit>,
    prefetch_next: usize,
    /// Most commits in one batch, and the output bytes per commit of the
    /// last batch.
    prefetch_batch: usize,
    prefetch_per: Option<usize>,
    /// Files read and checked ahead by [`Git::changes_read`].
    read_ahead: std::collections::HashMap<Vec<u8>, Vec<(Change, FileRead)>>,
    /// Every change ([`Git::changes`], `trust/` included) of the commits
    /// [`Git::changes_read`] listed, until [`Git::step_changes`] takes them.
    step_lists: std::collections::HashMap<Vec<u8>, Vec<Change>>,
    /// Reads asked of Git so far ([`Git::reads`]).
    reads: std::cell::Cell<u64>,
}

impl fmt::Debug for Git {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Git")
            .field("repo", &self.repo)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl Git {
    /// Opens the repository at `repo` with the `git` on the search path.
    pub fn open(repo: &Path) -> GitResult<Git> {
        Self::open_with(repo, OsString::from("git"), DEFAULT_TIMEOUT)
    }

    /// Opens with a given program and time limit.
    pub fn open_with(repo: &Path, program: OsString, timeout: Duration) -> GitResult<Git> {
        let mut g = Git {
            repo: repo.to_path_buf(),
            program,
            timeout,
            max_output: DEFAULT_MAX_OUTPUT,
            format: ObjectFormat::Sha1,
            empty_tree: Oid(vec![0; 20]),
            batch: None,
            prefetched: std::collections::HashMap::new(),
            prefetch_order: Vec::new(),
            prefetch_chain: Vec::new(),
            prefetch_next: 0,
            prefetch_batch: PREFETCH_BATCH,
            prefetch_per: None,
            read_ahead: std::collections::HashMap::new(),
            step_lists: std::collections::HashMap::new(),
            reads: std::cell::Cell::new(0),
        };
        let out = g.run("rev-parse", &["rev-parse", "--show-object-format"])?;
        g.format = match trim(&out) {
            b"sha1" => ObjectFormat::Sha1,
            b"sha256" => ObjectFormat::Sha256,
            _ => return Err(protocol("unknown object format")),
        };
        let out = g.run("hash-object", &["hash-object", "-t", "tree", "--stdin"])?;
        g.empty_tree = g.oid_of(trim(&out))?;
        Ok(g)
    }

    /// Path this handle was opened on.
    #[must_use]
    pub fn repo(&self) -> &Path {
        &self.repo
    }

    /// Absolute common Git directory of this repository (`git rev-parse
    /// --path-format=absolute --git-common-dir`), read-only source identity
    /// shared across worktrees.
    pub fn common_dir(&self) -> GitResult<PathBuf> {
        self.absolute_git_path("--git-common-dir")
    }

    pub(crate) fn git_dir(&self) -> GitResult<PathBuf> {
        self.absolute_git_path("--git-dir")
    }

    fn absolute_git_path(&self, arg: &str) -> GitResult<PathBuf> {
        let out = self.run("rev-parse", &["rev-parse", "--path-format=absolute", arg])?;
        let path = out.strip_suffix(b"\r\n").or_else(|| out.strip_suffix(b"\n")).unwrap_or(&out);
        if path.is_empty() {
            return Err(protocol("git directory is empty"));
        }
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            std::ffi::OsStr::from_bytes(path)
        };
        #[cfg(not(unix))]
        let path = std::str::from_utf8(path).map_err(|_| protocol("git directory is not UTF-8"))?;
        Ok(PathBuf::from(path))
    }

    /// Object format of the repository.
    #[must_use]
    pub fn format(&self) -> ObjectFormat {
        self.format
    }

    /// Id of the empty tree in this format.
    #[must_use]
    pub fn empty_tree(&self) -> &Oid {
        &self.empty_tree
    }

    /// Reads asked of Git since this handle opened: one per object
    /// `cat-file` reads (a commit, a blob) and one per other `git` process
    /// (a tree listing, a diff, a resolve). Incremental history checks keep
    /// this count bounded as history grows.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.get()
    }

    fn count(&self) {
        self.reads.set(self.reads.get().saturating_add(1));
    }

    fn oid_of(&self, hex: &[u8]) -> GitResult<Oid> {
        let text = std::str::from_utf8(hex).map_err(|_| protocol("object id is not text"))?;
        match Oid::from_hex(text) {
            Some(o) if o.0.len() == self.format.id_len() => Ok(o),
            _ => Err(protocol("invalid object id")),
        }
    }

    fn command(&self) -> Command {
        command_for(&self.program, &self.repo)
    }

    fn run(&self, what: &'static str, args: &[&str]) -> GitResult<Vec<u8>> {
        self.run_with(what, args, None)
    }

    /// [`Git::run`] with `input` on standard input (written by a thread, so
    /// a large output cannot dead-lock against it).
    fn run_with(&self, what: &'static str, args: &[&str], input: Option<Vec<u8>>) -> GitResult<Vec<u8>> {
        self.run_command(what, args, input, false)
    }

    fn run_command(&self, what: &'static str, args: &[&str], input: Option<Vec<u8>>, quiet_revision: bool) -> GitResult<Vec<u8>> {
        self.count();
        let mut c = self.command();
        c.args(args);
        let limits = Limits { timeout: self.timeout, max_output: self.max_output };
        let (status, out, err) = run_limited(c, what, input, limits)?;
        if !status.success() {
            if quiet_revision && status.code() == Some(1) && trim(&err).is_empty() {
                return Err(GitError::BadRevision { rev: String::new() });
            }
            return Err(GitError::Failed {
                what,
                status: status.code(),
                stderr: String::new(),
            });
        }
        Ok(out)
    }

    fn batch(&mut self) -> GitResult<&mut Batch> {
        if self.batch.is_none() {
            let mut child = self
                .command()
                .args(["cat-file", "--batch-command"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let stdin = child.stdin.take();
            let mut stdout = child.stdout.take().ok_or_else(|| protocol("no stdout"))?;
            let (tx, rx) = mpsc::sync_channel(64);
            thread::spawn(move || {
                let mut chunk = vec![0u8; CHUNK];
                loop {
                    match stdout.read(&mut chunk) {
                        Ok(0) => return,
                        Ok(n) => {
                            if tx.send(Ok(chunk.get(..n).unwrap_or_default().to_vec())).is_err() {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    }
                }
            });
            self.batch = Some(Batch {
                child,
                stdin,
                rx,
                buf: Vec::new(),
                pos: 0,
                timeout: self.timeout,
            });
        }
        self.batch.as_mut().ok_or_else(|| protocol("cat-file did not start"))
    }

    fn batch_call<T>(&mut self, f: impl FnOnce(&mut Batch) -> GitResult<T>) -> GitResult<T> {
        self.count();
        let b = self.batch()?;
        let got = f(b);
        if matches!(got, Err(GitError::Timeout { .. } | GitError::Protocol { .. } | GitError::Io(_))) {
            self.batch = None;
        }
        got
    }

    /// Resolves `rev` to a full commit id, once.
    ///
    /// [`GitError::BadRevision`] only when `git rev-parse --verify --quiet`
    /// answers that the revision names no commit: exit status 1 and no
    /// error output. Any other end of `git` (missing program, time-out,
    /// another status, an error message) keeps its own error, which
    /// [`GitError::is_fault`] calls a fault.
    pub fn resolve(&mut self, rev: &str) -> GitResult<Oid> {
        if rev.is_empty() || rev.starts_with('-') || rev.contains('\n') {
            return Err(GitError::BadRevision { rev: String::new() });
        }
        let spec = format!("{rev}^{{commit}}");
        let out = self.run_command("rev-parse", &["rev-parse", "--verify", "--quiet", "--end-of-options", &spec], None, true)?;
        self.oid_of(trim(&out))
    }

    /// Looks up the exact ref name, without Git's revision fallback or
    /// tag peeling. Only direct commit refs are accepted.
    pub(crate) fn resolve_full_ref(&self, name: &str) -> GitResult<Oid> {
        let bad = || GitError::BadRevision { rev: String::new() };
        if !name.starts_with("refs/") {
            return Err(bad());
        }
        self.run_command("check-ref-format", &["check-ref-format", name], None, true)?;
        let out = self.run("for-each-ref", &["for-each-ref", "--format=%(refname)%00%(objectname)%00%(objecttype)%00%(symref)", "--", name])?;
        for line in out.split(|b| *b == b'\n') {
            let mut parts = line.split(|b| *b == 0);
            if parts.next() != Some(name.as_bytes()) {
                continue;
            }
            if let (Some(hex), Some(b"commit"), Some(b""), None) = (parts.next(), parts.next(), parts.next(), parts.next()) {
                return self.oid_of(hex);
            }
            return Err(bad());
        }
        Err(bad())
    }

    /// Reads a commit from its raw object.
    pub fn read_commit(&mut self, oid: &Oid) -> GitResult<RawCommit> {
        let raw = self.batch_call(|b| match b.info(oid)? {
            None => Err(GitError::Missing { oid: oid.to_hex() }),
            Some((k, _)) if k != "commit" => Err(GitError::NotCommit { oid: oid.to_hex() }),
            Some((_, size)) if size > MAX_COMMIT_BYTES => Err(GitError::Limit {
                what: "commit object",
                max: MAX_COMMIT_BYTES,
            }),
            Some((k, size)) => b.contents(oid, &k, size),
        })?;
        self.parse_commit(oid, &raw)
    }

    fn parse_commit(&self, oid: &Oid, raw: &[u8]) -> GitResult<RawCommit> {
        let mut tree = None;
        let mut parents = Vec::new();
        let mut committer_secs = 0;
        for line in raw.split(|b| *b == b'\n') {
            if line.is_empty() {
                break;
            }
            if let Some(hex) = line.strip_prefix(b"tree ") {
                tree = Some(self.oid_of(hex)?);
            } else if let Some(hex) = line.strip_prefix(b"parent ") {
                parents.push(self.oid_of(hex)?);
            } else if let Some(rest) = line.strip_prefix(b"committer ") {
                committer_secs = committer_time(rest);
            }
        }
        Ok(RawCommit {
            oid: oid.clone(),
            tree: tree.ok_or_else(|| protocol("commit has no tree"))?,
            parents,
            committer_secs,
        })
    }

    /// The commits from `stop` (exclusive) to `target` (inclusive) along
    /// first parents, oldest first. `stop = None` walks to the root.
    /// `Ok(None)` when the walk reaches a root without meeting `stop`
    /// (the target does not extend it). A parent named by a raw object but
    /// absent (shallow boundary) is [`GitError::Missing`].
    pub fn first_parent_chain(&mut self, target: &Oid, stop: Option<&Oid>) -> GitResult<Option<Vec<RawCommit>>> {
        let mut out = Vec::new();
        let mut cur = target.clone();
        loop {
            if stop == Some(&cur) {
                break;
            }
            let c = self.read_commit(&cur)?;
            let next = c.parents.first().cloned();
            out.push(c);
            match next {
                Some(p) => cur = p,
                None if stop.is_some() => return Ok(None),
                None => break,
            }
        }
        out.reverse();
        Ok(Some(out))
    }

    /// Changed paths under `db/` and `trust/` of `commit` against its first
    /// parent (the empty tree when it has none), sorted by path.
    pub fn changes(&mut self, commit: &RawCommit) -> GitResult<Vec<Change>> {
        if !self.prefetched.contains_key(commit.oid.as_bytes()) && self.batch_starts_at(commit.oid.as_bytes()) {
            self.prefetch_batch()?;
        }
        if let Some(c) = self.prefetched.remove(commit.oid.as_bytes()) {
            return Ok(c);
        }
        let base = commit.parents.first().unwrap_or(&self.empty_tree).to_hex();
        let target = commit.oid.to_hex();
        let out = self.run(
            "diff-tree",
            &[
                "diff-tree",
                "-r",
                "-t",
                "-z",
                "--raw",
                "--no-renames",
                "--full-index",
                "--no-commit-id",
                &base,
                &target,
                "--",
                dump::DB_DIR,
                TRUST_DIR,
            ],
        )?;
        let mut changes = self.parse_raw(&out)?;
        changes.retain(managed_leaf);
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(changes)
    }

    /// Reads the changes of every commit in `commits` ahead, for the next
    /// [`Git::changes`] calls: one `git diff-tree --stdin` process per batch
    /// of the chain (each commit against its first parent, a root against
    /// the empty tree: the same flags and output as [`Git::changes`]). A
    /// batch holds at most 256 commits, fewer when the last batch's output
    /// per commit says it would pass an eighth of the output limit; the
    /// first batch is read here, each later one when its first commit is
    /// asked for.
    pub fn prefetch_changes(&mut self, commits: &[RawCommit]) -> GitResult<()> {
        if commits.len() < 2 {
            return Ok(());
        }
        self.prefetched.clear();
        self.read_ahead.clear();
        self.step_lists.clear();
        self.prefetch_order = commits.iter().map(|c| c.oid.as_bytes().to_vec()).collect();
        self.prefetch_chain = commits.to_vec();
        self.prefetch_next = 0;
        self.prefetch_per = None;
        self.prefetch_batch()
    }

    /// Batch size and output limit, for tests of the batched read.
    #[doc(hidden)]
    pub fn set_prefetch_limits(&mut self, batch: usize, max_output: usize) {
        self.prefetch_batch = batch.max(1);
        self.max_output = max_output;
    }

    fn batch_starts_at(&self, oid: &[u8]) -> bool {
        self.prefetch_chain.get(self.prefetch_next).is_some_and(|c| c.oid.as_bytes() == oid)
    }

    /// Reads the next batch of the prefetched chain. A batch over the output
    /// limit is read again in halves; a single commit over it, or a batch
    /// that times out, is left to [`Git::changes`], which reads it alone and
    /// reports its own error at its own step. After a time-out every later
    /// batch holds at most half the commits of the one that timed out.
    fn prefetch_batch(&mut self) -> GitResult<()> {
        let rest = self.prefetch_chain.len().saturating_sub(self.prefetch_next);
        if rest == 0 {
            return Ok(());
        }
        let mut n = rest.min(self.prefetch_batch);
        if let Some(per) = self.prefetch_per {
            n = n.min((self.max_output / 8 / per.max(1)).max(1));
        }
        loop {
            let at = self.prefetch_next;
            let batch = self.prefetch_chain.get(at..at + n).unwrap_or_default();
            match self.diff_batch(batch) {
                Ok((got, bytes)) => {
                    let keys: Vec<Vec<u8>> = batch.iter().map(|c| c.oid.as_bytes().to_vec()).collect();
                    for (k, ch) in keys.into_iter().zip(got) {
                        self.prefetched.insert(k, ch);
                    }
                    self.prefetch_next = at + n;
                    self.prefetch_per = Some(bytes / n);
                    return Ok(());
                }
                Err(GitError::Limit { .. }) if n > 1 => n /= 2,
                Err(GitError::Timeout { .. }) => {
                    // Left to `changes`; the next batch is half this one, so
                    // a slow repository is not asked the same size again.
                    self.prefetch_next = at + n;
                    self.prefetch_batch = (n / 2).max(1);
                    return Ok(());
                }
                Err(GitError::Limit { .. }) => {
                    self.prefetch_next = at + n;
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The changes of each commit of `commits` from one `git diff-tree
    /// --stdin`, and the output size.
    fn diff_batch(&self, commits: &[RawCommit]) -> GitResult<(Vec<Vec<Change>>, usize)> {
        let mut input = Vec::new();
        for c in commits {
            input.extend_from_slice(c.oid.to_hex().as_bytes());
            if let Some(p) = c.parents.first() {
                input.push(b' ');
                input.extend_from_slice(p.to_hex().as_bytes());
            }
            input.push(b'\n');
        }
        let out = self.run_with(
            "diff-tree",
            &[
                "diff-tree",
                "--stdin",
                "--always",
                "--root",
                "-r",
                "-t",
                "-z",
                "--raw",
                "--no-renames",
                "--full-index",
                "--",
                dump::DB_DIR,
                TRUST_DIR,
            ],
            Some(input),
        )?;
        // `<commit>\0` then that commit's `:<modes ids status>\0<path>\0`
        // records, for each input line in order.
        let mut segments: Vec<Vec<u8>> = Vec::with_capacity(commits.len());
        let mut fields = out.split(|b| *b == 0);
        while let Some(f) = fields.next() {
            if f.is_empty() {
                continue;
            }
            if f.first() == Some(&b':') {
                let seg = segments.last_mut().ok_or_else(|| protocol("diff-tree record before a commit"))?;
                let path = fields.next().ok_or_else(|| protocol("diff-tree path"))?;
                seg.extend_from_slice(f);
                seg.push(0);
                seg.extend_from_slice(path);
                seg.push(0);
            } else {
                let i = segments.len();
                let want = commits.get(i).ok_or_else(|| protocol("diff-tree answered more commits"))?;
                if self.oid_of(f)? != want.oid {
                    return Err(protocol("diff-tree answered another commit"));
                }
                segments.push(Vec::new());
            }
        }
        if segments.len() != commits.len() {
            return Err(protocol("diff-tree answered fewer commits"));
        }
        let mut got = Vec::with_capacity(commits.len());
        for seg in &segments {
            let mut changes = self.parse_raw(seg)?;
            changes.retain(managed_leaf);
            changes.sort_by(|a, b| a.path.cmp(&b.path));
            got.push(changes);
        }
        Ok((got, out.len()))
    }

    fn parse_raw(&self, out: &[u8]) -> GitResult<Vec<Change>> {
        let mut fields = out.split(|b| *b == 0);
        let mut changes = Vec::new();
        while let Some(head) = fields.next() {
            if head.is_empty() {
                continue;
            }
            let head = head.strip_prefix(b":").ok_or_else(|| protocol("diff-tree record"))?;
            let parts: Vec<&[u8]> = head.split(|b| *b == b' ').collect();
            let [om, nm, oo, no, st] = parts.as_slice() else {
                return Err(protocol("diff-tree record fields"));
            };
            let path = fields.next().ok_or_else(|| protocol("diff-tree path"))?;
            changes.push(Change {
                path: path.to_vec(),
                old_mode: octal(om)?,
                new_mode: octal(nm)?,
                old_oid: self.oid_of(oo)?,
                new_oid: self.oid_of(no)?,
                status: *st.first().ok_or_else(|| protocol("diff-tree status"))?,
            });
        }
        Ok(changes)
    }

    /// The `db/` paths that differ between the trees of `from` and `to`,
    /// sorted by path (`diff-tree` with the flags of [`Git::changes`]).
    pub fn diff_db(&mut self, from: &Oid, to: &Oid) -> GitResult<Vec<Change>> {
        let (a, b) = (from.to_hex(), to.to_hex());
        let out = self.run(
            "diff-tree",
            &["diff-tree", "-r", "-z", "--raw", "--no-renames", "--full-index", "--no-commit-id", &a, &b, "--", dump::DB_DIR],
        )?;
        let mut changes = self.parse_raw(&out)?;
        changes.retain(|c| in_dir(&c.path, dump::DB_DIR));
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(changes)
    }

    /// Every entry under `db/` of `commit`'s tree, recursively, by path.
    pub fn list_db(&mut self, commit: &Oid) -> GitResult<Vec<TreeEntry>> {
        let hex = commit.to_hex();
        let out = self.run("ls-tree", &["ls-tree", "-r", "-z", "--full-tree", &hex, "--", dump::DB_DIR])?;
        let mut entries = self.parse_tree(&out)?;
        entries.retain(|e| in_dir(&e.path, dump::DB_DIR));
        Ok(entries)
    }

    fn parse_tree(&self, out: &[u8]) -> GitResult<Vec<TreeEntry>> {
        let mut entries = Vec::new();
        for rec in out.split(|b| *b == 0) {
            if rec.is_empty() {
                continue;
            }
            let tab = rec.iter().position(|b| *b == b'\t').ok_or_else(|| protocol("ls-tree record"))?;
            let (meta, path) = rec.split_at(tab);
            let parts: Vec<&[u8]> = meta.split(|b| *b == b' ').collect();
            let [mode, kind, oid] = parts.as_slice() else {
                return Err(protocol("ls-tree record fields"));
            };
            entries.push(TreeEntry {
                path: path.get(1..).unwrap_or_default().to_vec(),
                mode: octal(mode)?,
                kind: String::from_utf8_lossy(kind).into_owned(),
                oid: self.oid_of(oid)?,
            });
        }
        Ok(entries)
    }

    /// Reads a blob by mode and id: mode `100644`/`100755` only, a blob,
    /// at most [`MAX_BLOB_BYTES`] (size is checked before any byte is
    /// read).
    pub fn read_blob(&mut self, mode: u32, oid: &Oid) -> GitResult<BlobRead> {
        if mode != 0o100_644 && mode != 0o100_755 {
            return Ok(BlobRead::Bad(BadReason::Mode));
        }
        self.batch_call(|b| match b.info(oid)? {
            None => Err(GitError::Missing { oid: oid.to_hex() }),
            Some((k, _)) if k != "blob" => Ok(BlobRead::Bad(BadReason::NotBlob)),
            Some((_, size)) if size > MAX_BLOB_BYTES => Ok(BlobRead::Bad(BadReason::TooLarge)),
            Some((k, size)) => b.contents(oid, &k, size).map(BlobRead::Bytes),
        })
    }

    /// What a changed `db/` path holds after the change. The path is
    /// checked against the managed grammar before its content is read.
    pub fn read_change(&mut self, change: &Change) -> GitResult<FileRead> {
        if change.is_delete() {
            return Ok(FileRead::Absent);
        }
        self.read_entry(&change.path, change.new_mode, &change.new_oid)
    }

    /// [`Git::read_change`] for every change, in order: the blobs are read
    /// one after the other through `cat-file`, then the files are checked
    /// ([`dump::classify`], a pure function) on several threads.
    pub fn read_changes(&mut self, changes: &[Change]) -> GitResult<Vec<FileRead>> {
        let raw = self.read_raw(changes)?;
        let out = classify_all(raw);
        if out.len() != changes.len() {
            return Err(protocol("a file check thread failed"));
        }
        Ok(out)
    }

    /// The non-trust changes of `commit` with what each path holds
    /// ([`Git::changes`], then [`Git::read_changes`]). After
    /// [`Git::prefetch_changes`], the files of the next commits of the
    /// chain are read and checked together with this one's, on several
    /// threads, and kept for their own calls; the result of every call is
    /// the same.
    pub fn changes_read(&mut self, commit: &RawCommit) -> GitResult<Vec<(Change, FileRead)>> {
        let key = commit.oid.as_bytes().to_vec();
        if let Some(r) = self.read_ahead.remove(&key) {
            return Ok(r);
        }
        let mut window: Vec<(Vec<u8>, Vec<Change>)> = Vec::new();
        let all = self.changes(commit)?;
        let first: Vec<Change> = all.iter().filter(|c| !c.is_trust()).cloned().collect();
        self.step_lists.insert(key.clone(), all);
        window.push((key.clone(), first));
        if let Some(at) = self.prefetch_order.iter().position(|o| *o == key) {
            let next: Vec<Vec<u8>> = self.prefetch_order.iter().skip(at + 1).take(READ_AHEAD - 1).cloned().collect();
            for o in next {
                if !self.prefetched.contains_key(&o) && self.batch_starts_at(&o) && self.prefetch_batch().is_err() {
                    break;
                }
                let Some(ch) = self.prefetched.remove(&o) else { break };
                let data: Vec<Change> = ch.iter().filter(|c| !c.is_trust()).cloned().collect();
                self.step_lists.insert(o.clone(), ch);
                window.push((o, data));
            }
        }
        // Blobs in order; the first failure is this call's error, as one
        // read after another would give.
        let mut raw = Vec::new();
        let mut sizes = Vec::with_capacity(window.len());
        for (i, (_, ch)) in window.iter().enumerate() {
            match self.read_raw(ch) {
                Ok(r) => {
                    sizes.push(r.len());
                    raw.extend(r);
                }
                Err(e) if i == 0 => return Err(e),
                Err(_) => break,
            }
        }
        let reads = classify_all(raw);
        if reads.len() != sizes.iter().sum::<usize>() {
            return Err(protocol("a file check thread failed"));
        }
        let mut reads = reads.into_iter();
        let mut out = Vec::new();
        for (i, ((oid, ch), n)) in window.into_iter().zip(sizes).enumerate() {
            let got: Vec<(Change, FileRead)> = ch.into_iter().zip(reads.by_ref().take(n)).collect();
            if i == 0 {
                out = got;
            } else {
                self.read_ahead.insert(oid, got);
            }
        }
        Ok(out)
    }

    /// Every change of `commit` ([`Git::changes`], `trust/` included), the
    /// list [`Git::changes_read`] kept for it when it listed the commit,
    /// else listed now. Replay reads `trust/anchor.vtx` of the step from
    /// it, with the same first parent and path rules as the data files.
    pub fn step_changes(&mut self, commit: &RawCommit) -> GitResult<Vec<Change>> {
        match self.step_lists.remove(commit.oid.as_bytes()) {
            Some(all) => Ok(all),
            None => self.changes(commit),
        }
    }

    fn read_raw(&mut self, changes: &[Change]) -> GitResult<Vec<RawRead>> {
        let mut raw = Vec::with_capacity(changes.len());
        for ch in changes {
            if ch.is_delete() {
                raw.push(RawRead::Done(FileRead::Absent));
                continue;
            }
            let Some(text) = std::str::from_utf8(&ch.path).ok().filter(|t| dump::parse_path(t).is_some()) else {
                raw.push(RawRead::Done(FileRead::Bad { reason: BadReason::Path }));
                continue;
            };
            let text = text.to_owned();
            raw.push(match self.read_blob(ch.new_mode, &ch.new_oid)? {
                BlobRead::Bad(reason) => RawRead::Done(FileRead::Bad { reason }),
                BlobRead::Bytes(bytes) => RawRead::Bytes(text, bytes),
            });
        }
        Ok(raw)
    }

    /// What `path` holds in `commit`'s tree.
    pub fn read_path(&mut self, commit: &Oid, path: &str) -> GitResult<FileRead> {
        if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
            return Ok(FileRead::Bad { reason: BadReason::Path });
        }
        let Some(e) = self.path_entry(commit, path)? else {
            return Ok(FileRead::Absent);
        };
        self.read_entry(&e.path, e.mode, &e.oid)
    }

    pub(crate) fn path_entry(&self, commit: &Oid, path: &str) -> GitResult<Option<TreeEntry>> {
        let hex = commit.to_hex();
        let out = self.run("ls-tree", &["ls-tree", "-z", "--full-tree", &hex, "--", path])?;
        Ok(self.parse_tree(&out)?.into_iter().find(|e| e.path == path.as_bytes()))
    }

    fn read_entry(&mut self, path: &[u8], mode: u32, oid: &Oid) -> GitResult<FileRead> {
        let Some(text) = std::str::from_utf8(path).ok().filter(|t| dump::parse_path(t).is_some()) else {
            return Ok(FileRead::Bad { reason: BadReason::Path });
        };
        let text = text.to_owned();
        Ok(match self.read_blob(mode, oid)? {
            BlobRead::Bad(reason) => FileRead::Bad { reason },
            BlobRead::Bytes(bytes) => match dump::classify(&text, &bytes) {
                Ok(f) => FileRead::Usable(f),
                Err(reason) => FileRead::Bad { reason },
            },
        })
    }
}

/// Commits whose files [`Git::changes_read`] reads and checks together.
const READ_AHEAD: usize = 16;
/// Most commits in one `diff-tree --stdin` of [`Git::prefetch_changes`].
const PREFETCH_BATCH: usize = 256;

/// A changed path before its file is checked.
enum RawRead {
    Done(FileRead),
    Bytes(String, Vec<u8>),
}

/// [`dump::classify`] of every read, in order, on up to 8 threads (it is a
/// pure function of the path and the bytes). A thread that fails leaves
/// the output short; callers compare the length.
fn classify_all(raw: Vec<RawRead>) -> Vec<FileRead> {
    fn one(r: RawRead) -> FileRead {
        match r {
            RawRead::Done(f) => f,
            RawRead::Bytes(text, bytes) => match dump::classify(&text, &bytes) {
                Ok(f) => FileRead::Usable(f),
                Err(reason) => FileRead::Bad { reason },
            },
        }
    }
    let threads = thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    if threads < 2 || raw.len() < 2 {
        return raw.into_iter().map(one).collect();
    }
    let per = raw.len().div_ceil(threads);
    let mut chunks: Vec<Vec<RawRead>> = Vec::new();
    let mut it = raw.into_iter();
    loop {
        let c: Vec<RawRead> = it.by_ref().take(per).collect();
        if c.is_empty() {
            break;
        }
        chunks.push(c);
    }
    thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|c| s.spawn(move || c.into_iter().map(one).collect::<Vec<_>>()))
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

fn trim(b: &[u8]) -> &[u8] {
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |i| i + 1);
    b.get(..end).unwrap_or_default()
}

fn octal(b: &[u8]) -> GitResult<u32> {
    let text = std::str::from_utf8(b).map_err(|_| protocol("mode is not text"))?;
    u32::from_str_radix(text, 8).map_err(|_| protocol("invalid tree mode"))
}

/// Seconds of a `committer` line's value (`Name <mail> secs tz`); 0 when
/// it does not parse.
fn committer_time(rest: &[u8]) -> i64 {
    let Some(gt) = rest.iter().rposition(|b| *b == b'>') else {
        return 0;
    };
    let tail = rest.get(gt + 1..).unwrap_or_default();
    std::str::from_utf8(tail)
        .ok()
        .and_then(|t| t.split_ascii_whitespace().next())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used)]
mod transport_tests {
    use super::*;

    /// A repository whose `.git/config` allows the `ext::` transport: an
    /// engine Git command still refuses it, so the command it names never
    /// runs. Without `GIT_ALLOW_PROTOCOL` the same command does run (the
    /// check is not vacuous on this Git).
    #[test]
    fn no_transport_runs_whatever_the_repository_config_allows() {
        let base = std::env::temp_dir().join(format!("cretula-gitsrc-transport-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        crate::fsperm::create_private_dir(&base).expect("dir");
        let repo = base.join("repo");
        let init = Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(&repo)
            .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .expect("git init");
        assert!(init.success());
        let allow = command_for(std::ffi::OsStr::new("git"), &repo).args(["config", "protocol.ext.allow", "always"]).status().expect("git config");
        assert!(allow.success());
        let marker = base.join("ran");
        let remote = format!("ext::sh -c touch% {}", marker.display());
        let limits = Limits { timeout: DEFAULT_TIMEOUT, max_output: 1 << 20 };

        let mut c = command_for(std::ffi::OsStr::new("git"), &repo);
        c.args(["ls-remote", &remote]);
        let (status, _, err) = run_limited(c, "ls-remote", None, limits).expect("ran");
        assert!(!status.success(), "the transport was refused");
        assert!(!marker.exists(), "the configured ext:: command ran: {}", String::from_utf8_lossy(&err));

        let mut c = command_for(std::ffi::OsStr::new("git"), &repo);
        c.env_remove("GIT_ALLOW_PROTOCOL").args(["ls-remote", &remote]);
        let _ = run_limited(c, "ls-remote", None, limits).expect("ran");
        assert!(marker.exists(), "without GIT_ALLOW_PROTOCOL the ext:: command runs on this Git");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Item 3 of the final review (area D): the setting that refuses every
    /// transport is the name no transport has, whatever Git runs here. With
    /// `file` allowed, a partial clone fetched its missing objects from a
    /// local promisor remote on Git without the May 2024 fixes (D-2).
    #[test]
    fn every_engine_git_command_allows_no_transport() {
        let c = command_for(std::ffi::OsStr::new("git"), Path::new("."));
        let env: Vec<_> = c.get_envs().filter(|(k, _)| *k == "GIT_ALLOW_PROTOCOL").map(|(_, v)| v).collect();
        assert_eq!(env, [Some(std::ffi::OsStr::new("none"))]);
    }

    /// The same, run: a local repository at a plain path is the `file`
    /// transport, and an engine Git command refuses it. With `file`
    /// allowed the same command reads it (the check is not vacuous).
    #[test]
    fn a_local_path_remote_is_refused() {
        let base = std::env::temp_dir().join(format!("cretula-gitsrc-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        crate::fsperm::create_private_dir(&base).expect("dir");
        let (repo, other) = (base.join("repo"), base.join("other"));
        for r in [&repo, &other] {
            let init = Command::new("git")
                .arg("init")
                .arg("-q")
                .arg(r)
                .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .expect("git init");
            assert!(init.success());
        }
        let limits = Limits { timeout: DEFAULT_TIMEOUT, max_output: 1 << 20 };
        let mut c = command_for(std::ffi::OsStr::new("git"), &repo);
        c.arg("ls-remote").arg(&other);
        let (status, _, err) = run_limited(c, "ls-remote", None, limits).expect("ran");
        assert!(!status.success(), "the file transport was refused");
        assert!(String::from_utf8_lossy(&err).contains("transport 'file' not allowed"), "{}", String::from_utf8_lossy(&err));

        let mut c = command_for(std::ffi::OsStr::new("git"), &repo);
        c.env("GIT_ALLOW_PROTOCOL", "file").arg("ls-remote").arg(&other);
        let (status, _, err) = run_limited(c, "ls-remote", None, limits).expect("ran");
        assert!(status.success(), "with file allowed the local remote is read: {}", String::from_utf8_lossy(&err));
        let _ = std::fs::remove_dir_all(&base);
    }
}