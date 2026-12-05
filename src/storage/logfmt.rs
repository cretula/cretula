// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! On-disk format of the append-log backend and the in-memory index built
//! from it.
//!
//! # `.vlog`
//!
//! The first 8 KiB hold two superblock slots (offsets 0 and 4096). Each
//! slot stores its 256-byte header twice, at slot offsets 0 and 2048; the
//! two copies must match byte for byte. Transaction `t` is published by
//! slot `t % 2`.
//!
//! ```text
//! 0   [8]  magic "CRETLOG1"    8 u16 major    10 u16 minor    12 u32 slot size (4096)
//! 16  u64  txn                 24 u64 log_len                 32 u64 generation
//! 40  [32] head commit         72 [32] db root               104 [16] store uuid
//! 120 [32] genesis anchor      152 i64 time_ms               160 u64 head frame offset
//! 168 [32] local state hash
//! 200 u8   rewrite source flag, 7 zero bytes, 208 u64 source generation, 216 u64 source txn
//! 224 [28] reserved (zero)     252 u32 crc32c(0..252)
//! ```
//!
//! After the slots the file only grows. A frame is
//! `u32 crc32c(rest) | u8 kind | u8 codec | u32 len | u32 raw_len | [16] hash prefix | content`.
//! Object frames carry the object kind (never 0); codec `0x80` marks the
//! masked form. Kind 0 marks a meta frame whose codec says what it is:
//! key-value operations, imported commit log records, or the commit frame
//! that ends every transaction. Bytes past the committed `log_len` are
//! ignored and overwritten by the next commit.
//!
//! # `.vidx`
//!
//! A base snapshot of the whole index at one transaction, then one record
//! per later transaction, appended after its commit point:
//!
//! ```text
//! base:   [8] magic "CRETIDX1" | u16 major | u16 minor | [16] store uuid | u64 generation
//!         | u64 base length | the index | u32 crc32c(base before it)
//! record: u32 len | u64 end | u64 commit frame offset | u32 commit frame CRC
//!         | commit frame content (length-prefixed) | objects | key-value operations
//!         | u32 crc32c continued from the previous CRC over len and body
//! ```
//!
//! Each record's CRC continues the one before it (the base's, then each
//! record's), so a record only fits after the bytes it was written after.
//! A record cut short at the end of the file is ignored (the next open
//! catches up from the log); any other damage makes the whole file unused.
//! The state the file ends at is bound to the commit frame it was taken at
//! (offset and CRC), so a `.vidx` from an abandoned branch of the log is
//! never used. A writer rewrites the base once the records outgrow it.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use super::ordered::Ordered;
use super::vfs::VfsFile;
use super::{
    CommitDecoder, Error, Hash, Head, Kv, LocalState, ObjKind, ObjectHasher, Repr, Result, StepId,
    StepKind, StepRecord, TxnDigest, check_object, verify_object,
};
use crate::crc32c::{crc32c, crc32c_append};
use crate::varint;

pub(crate) type Bytes = Arc<[u8]>;
pub(super) type KvTables = BTreeMap<Kv, Ordered<Bytes, Bytes>>;

/// Physical format version of `.vlog`.
pub(crate) const FORMAT: (u16, u16) = (1, 0);
/// Format version of `.vidx`; any other version is not read.
const IX_FORMAT: (u16, u16) = (2, 0);
/// Base header up to and including the base length.
const IX_HEAD: usize = 8 + 4 + 16 + 8 + 8;
pub(crate) const SLOT_SIZE: u64 = 4096;
const COPY_AT: usize = 2048;
pub(crate) const SB_LEN: usize = 256;
pub(crate) const LOG_START: u64 = 2 * SLOT_SIZE;
/// Frame header length.
pub(crate) const HDR: usize = 30;
const SB_MAGIC: &[u8; 8] = b"CRETLOG1";
const IX_MAGIC: &[u8; 8] = b"CRETIDX1";
pub(crate) const CODEC_MASKED: u8 = 0x80;
pub(crate) const META_KV: u8 = 1;
pub(crate) const META_COMMIT: u8 = 2;
pub(crate) const META_LOG: u8 = 3;
/// Commit frame content without steps.
pub(crate) const COMMIT_FIXED: usize = 8 + 8 + 4 + 4 + 1 + 72 + 32 + 32 + 4;
/// One step inside a commit frame.
pub(crate) const STEP_LEN: usize = 1 + 72;
/// Upper bound of the per-operation bytes of a key-value op besides key
/// and value (tag, two lengths, presence byte).
pub(crate) const KV_OP_MAX: usize = 3 + 2 + 1 + 4;
/// Meta frames are cut near this size.
pub(crate) const FRAME_TARGET: usize = 1 << 20;
/// Every transaction ends on a multiple of this.
pub(crate) const SECTOR: u64 = 512;
/// Largest meta frame a reader accepts before reading it.
pub(crate) const MAX_META_FRAME: u32 = 256 << 20;
const READ_CHUNK: usize = 1 << 20;

pub(crate) fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn eof_is_corrupt(e: io::Error, what: &'static str) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        corrupt(what)
    } else {
        Error::Io(e)
    }
}

// ---------------------------------------------------------------- byte reader

pub(crate) struct Rd<'a> {
    b: &'a [u8],
    p: usize,
    what: &'static str,
}

impl<'a> Rd<'a> {
    pub(crate) fn new(b: &'a [u8], what: &'static str) -> Self {
        Self { b, p: 0, what }
    }

    fn bad(&self) -> Error {
        corrupt(self.what)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or_else(|| self.bad())?;
        let s = self.b.get(self.p..end).ok_or_else(|| self.bad())?;
        self.p = end;
        Ok(s)
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        let [b] = self.arr::<1>()?;
        Ok(b)
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.arr()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.arr()?))
    }

    pub(crate) fn hash(&mut self) -> Result<Hash> {
        Ok(Hash(self.arr()?))
    }

    fn varint(&mut self) -> Result<u64> {
        let rest = self.b.get(self.p..).ok_or_else(|| self.bad())?;
        let (v, used) = varint::decode_u64(rest).map_err(|_| self.bad())?;
        self.p += used;
        Ok(v)
    }

    /// A count or length that cannot exceed the bytes left.
    fn count(&mut self) -> Result<usize> {
        let v = usize::try_from(self.varint()?).map_err(|_| self.bad())?;
        if v > self.b.len() - self.p {
            return Err(self.bad());
        }
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.count()?;
        self.take(n)
    }

    pub(crate) fn done(&self) -> bool {
        self.p == self.b.len()
    }

    fn end(&self) -> Result<()> {
        if self.done() { Ok(()) } else { Err(self.bad()) }
    }
}

fn put_hash(out: &mut Vec<u8>, h: &Hash) {
    out.extend_from_slice(&h.0);
}

fn put_head(out: &mut Vec<u8>, h: &Head) {
    put_hash(out, &h.commit);
    put_hash(out, &h.db_root);
    out.extend_from_slice(&h.time_ms.to_le_bytes());
}

fn read_head(r: &mut Rd<'_>, txn: u64) -> Result<Head> {
    Ok(Head {
        txn,
        commit: r.hash()?,
        db_root: r.hash()?,
        time_ms: r.i64()?,
    })
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    varint::encode_u64(b.len() as u64, out);
    out.extend_from_slice(b);
}

// ---------------------------------------------------------------- superblock

/// One decoded superblock slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Superblock {
    pub txn: u64,
    pub log_len: u64,
    pub generation: u64,
    pub head_commit: Hash,
    pub db_root: Hash,
    pub store_uuid: [u8; 16],
    pub genesis: Hash,
    pub time_ms: i64,
    pub head_frame: u64,
    pub local_hash: Hash,
    /// `(generation, txn)` a rewrite copied this file from.
    pub source: Option<(u64, u64)>,
}

impl Superblock {
    pub(crate) fn head(&self) -> Head {
        Head {
            txn: self.txn,
            commit: self.head_commit,
            db_root: self.db_root,
            time_ms: self.time_ms,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(SB_LEN);
        b.extend_from_slice(SB_MAGIC);
        b.extend_from_slice(&FORMAT.0.to_le_bytes());
        b.extend_from_slice(&FORMAT.1.to_le_bytes());
        b.extend_from_slice(&(SLOT_SIZE as u32).to_le_bytes());
        b.extend_from_slice(&self.txn.to_le_bytes());
        b.extend_from_slice(&self.log_len.to_le_bytes());
        b.extend_from_slice(&self.generation.to_le_bytes());
        put_hash(&mut b, &self.head_commit);
        put_hash(&mut b, &self.db_root);
        b.extend_from_slice(&self.store_uuid);
        put_hash(&mut b, &self.genesis);
        b.extend_from_slice(&self.time_ms.to_le_bytes());
        b.extend_from_slice(&self.head_frame.to_le_bytes());
        put_hash(&mut b, &self.local_hash);
        match self.source {
            Some((g, t)) => {
                b.push(1);
                b.extend_from_slice(&[0; 7]);
                b.extend_from_slice(&g.to_le_bytes());
                b.extend_from_slice(&t.to_le_bytes());
            }
            None => b.extend_from_slice(&[0; 24]),
        }
        b.resize(SB_LEN - 4, 0);
        let crc = crc32c(&b);
        b.extend_from_slice(&crc.to_le_bytes());
        b
    }

    /// `Ok(None)` for a slot that is not valid; `Unsupported` for a valid
    /// slot of a format this build cannot read.
    pub(crate) fn decode(b: &[u8]) -> Result<Option<Superblock>> {
        if b.len() != SB_LEN {
            return Ok(None);
        }
        let body = b.get(..SB_LEN - 4).unwrap_or_default();
        let mut r = Rd::new(b, "superblock");
        if r.take(8)? != SB_MAGIC {
            return Ok(None);
        }
        let stored = Rd::new(b.get(SB_LEN - 4..).unwrap_or_default(), "superblock").u32()?;
        if crc32c(body) != stored {
            return Ok(None);
        }
        let found = (r.u16()?, r.u16()?);
        if found.0 != FORMAT.0 || found.1 > FORMAT.1 {
            return Err(Error::Unsupported {
                found,
                supported: FORMAT,
            });
        }
        if u64::from(r.u32()?) != SLOT_SIZE {
            return Ok(None);
        }
        let txn = r.u64()?;
        let log_len = r.u64()?;
        let generation = r.u64()?;
        let head_commit = r.hash()?;
        let db_root = r.hash()?;
        let mut store_uuid = [0u8; 16];
        store_uuid.copy_from_slice(r.take(16)?);
        let genesis = r.hash()?;
        let time_ms = r.i64()?;
        let head_frame = r.u64()?;
        let local_hash = r.hash()?;
        let flag = r.u8()?;
        let pad = r.take(7)?;
        let (g, t) = (r.u64()?, r.u64()?);
        let source = match flag {
            0 if g == 0 && t == 0 => None,
            1 => Some((g, t)),
            _ => return Ok(None),
        };
        if pad.iter().any(|x| *x != 0) || r.take(SB_LEN - 4 - 224)?.iter().any(|x| *x != 0) {
            return Ok(None);
        }
        Ok(Some(Superblock {
            txn,
            log_len,
            generation,
            head_commit,
            db_root,
            store_uuid,
            genesis,
            time_ms,
            head_frame,
            local_hash,
            source,
        }))
    }
}

/// Offset of the slot that publishes `txn`.
pub(crate) fn slot_offset(txn: u64) -> u64 {
    (txn % 2) * SLOT_SIZE
}

/// The bytes written into a slot: the header, zeros, and the copy.
pub(crate) fn slot_bytes(sb: &Superblock) -> Vec<u8> {
    let h = sb.encode();
    let mut out = h.clone();
    out.resize(COPY_AT, 0);
    out.extend_from_slice(&h);
    out
}

/// Reads up to `len` bytes at `off`; shorter at the end of the file.
pub(crate) fn read_upto<F: VfsFile + ?Sized>(f: &F, off: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while let Some(rest) = buf.get_mut(done..) {
        if rest.is_empty() {
            break;
        }
        let n = f.read_at(rest, off + done as u64)?;
        if n == 0 {
            break;
        }
        done += n;
    }
    buf.truncate(done);
    Ok(buf)
}

/// Both slots as read.
pub(crate) struct Slots {
    /// Raw bytes of both slots, to notice any change cheaply.
    pub raw: Vec<u8>,
    /// Slots that pass the checks that need no log, newest first.
    pub valid: Vec<Superblock>,
    /// Newest txn among slots whose copies match, CRC is good, and position
    /// fits, whatever their length. A handle may only remember these raw
    /// bytes when it settled on this txn.
    pub newest_seen: Option<u64>,
    unsupported: Option<(u16, u16)>,
}

impl Slots {
    /// The valid slots, or why there are none. A slot of a newer format
    /// with a good checksum refuses the whole file, even when an older slot
    /// is readable: an older build must not write over a newer store.
    pub(crate) fn candidates(&self) -> Result<Vec<Superblock>> {
        if let Some(found) = self.unsupported {
            return Err(Error::Unsupported {
                found,
                supported: FORMAT,
            });
        }
        let Some(first) = self.valid.first() else {
            return Err(corrupt("superblock"));
        };
        let (g, u) = (first.generation, first.store_uuid);
        Ok(self
            .valid
            .iter()
            .filter(|s| s.generation == g && s.store_uuid == u)
            .copied()
            .collect())
    }
}

/// Reads both slots, then the file length. In this order a committed
/// length in a slot never exceeds the length read: frames are on disk
/// before their slot, and the file never shrinks.
pub(crate) fn read_slots<F: VfsFile + ?Sized>(f: &F) -> Result<Slots> {
    let raw = read_upto(f, 0, LOG_START as usize)?;
    let file_len = f.len()?;
    let mut valid = Vec::new();
    let mut newest_seen: Option<u64> = None;
    let mut unsupported = None;
    for i in 0..2usize {
        let at = i * SLOT_SIZE as usize;
        let a = raw.get(at..at + SB_LEN);
        let b = raw.get(at + COPY_AT..at + COPY_AT + SB_LEN);
        let (Some(a), Some(b)) = (a, b) else { continue };
        if a != b {
            continue;
        }
        let sb = match Superblock::decode(a) {
            Ok(Some(sb)) => sb,
            Ok(None) => continue,
            Err(Error::Unsupported { found, .. }) => {
                unsupported = Some(found);
                continue;
            }
            Err(e) => return Err(e),
        };
        if slot_offset(sb.txn) != at as u64 {
            continue;
        }
        newest_seen = Some(newest_seen.map_or(sb.txn, |n| n.max(sb.txn)));
        let ok = sb.log_len <= file_len
            && sb.head_frame >= LOG_START
            && sb.head_frame.checked_add(HDR as u64).is_some_and(|e| e <= sb.log_len);
        if ok {
            valid.push(sb);
        }
    }
    valid.sort_by_key(|s| std::cmp::Reverse(s.txn));
    Ok(Slots {
        raw,
        valid,
        newest_seen,
        unsupported,
    })
}

// ---------------------------------------------------------------- frames

pub(crate) struct FrameHead {
    pub crc: u32,
    pub kind: u8,
    pub codec: u8,
    pub len: u32,
    pub raw_len: u32,
    pub prefix: [u8; 16],
}

pub(crate) fn frame_head(b: &[u8]) -> Result<FrameHead> {
    let mut r = Rd::new(b, "frame header");
    let crc = r.u32()?;
    let kind = r.u8()?;
    let codec = r.u8()?;
    let len = r.u32()?;
    let raw_len = r.u32()?;
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(r.take(16)?);
    Ok(FrameHead {
        crc,
        kind,
        codec,
        len,
        raw_len,
        prefix,
    })
}

/// Appends a frame and returns its CRC.
pub(crate) fn put_frame(out: &mut Vec<u8>, kind: u8, codec: u8, prefix: &[u8], content: &[u8]) -> u32 {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    out.push(kind);
    out.push(codec);
    let len = content.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    let mut p = [0u8; 16];
    for (d, s) in p.iter_mut().zip(prefix) {
        *d = *s;
    }
    out.extend_from_slice(&p);
    out.extend_from_slice(content);
    let crc = crc32c(out.get(start + 4..).unwrap_or_default());
    if let Some(d) = out.get_mut(start..start + 4) {
        d.copy_from_slice(&crc.to_le_bytes());
    }
    crc
}

/// CRC over the concatenated frame CRCs of a transaction.
pub(crate) fn chain_crc(crcs: &[u32]) -> u32 {
    let mut b = Vec::with_capacity(crcs.len() * 4);
    for c in crcs {
        b.extend_from_slice(&c.to_le_bytes());
    }
    crc32c(&b)
}

pub(crate) fn codec_of(repr: Repr) -> u8 {
    match repr {
        Repr::Full => 0,
        Repr::Masked => CODEC_MASKED,
    }
}

/// Where an object's frame is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Loc {
    pub off: u64,
    pub len: u32,
    pub kind: ObjKind,
    pub repr: Repr,
}

/// Reads and checks the object at `loc`: header fields, hash prefix, and
/// the full hash. The length is checked before anything is reserved: no
/// longer than an object of its kind may be ([`check_object`]), and a frame
/// longer than one read chunk must end within the file.
pub(crate) fn read_object<F: VfsFile + ?Sized>(f: &F, loc: &Loc, h: &Hash, hasher: &dyn ObjectHasher) -> Result<Vec<u8>> {
    check_object(loc.kind, loc.repr, loc.len as usize).map_err(|_| corrupt("object frame header"))?;
    let total = HDR + loc.len as usize;
    if total > READ_CHUNK {
        let len = f.len()?;
        if loc.off.checked_add(total as u64).is_none_or(|end| end > len) {
            return Err(corrupt("object frame is past the end"));
        }
    }
    let mut buf = vec![0u8; total];
    f.read_exact_at(&mut buf, loc.off)
        .map_err(|e| eof_is_corrupt(e, "object frame is past the end"))?;
    let fh = frame_head(&buf)?;
    if fh.kind != loc.kind.0 || fh.codec != codec_of(loc.repr) || fh.len != loc.len || h.0.get(..16) != Some(&fh.prefix[..]) {
        return Err(corrupt("object frame header"));
    }
    buf.drain(..HDR);
    #[cfg(feature = "fault-injection")]
    super::growth_probe::record(|w| w.point_hashes += 1);
    verify_object(hasher, h, loc.kind, loc.repr, &buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------- commit frames and log records

/// Content of a commit frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct CommitRec {
    pub txn: u64,
    pub first_frame: u64,
    pub frames: u32,
    pub chain: u32,
    /// Starts a file written by a rewrite (or creation): no publish record;
    /// the commit log comes from the log frames before it.
    pub checkpoint: bool,
    pub head: Head,
    pub local_hash: Hash,
    /// [TxnDigest] of the transaction; zero for a checkpoint.
    pub digest: Hash,
    pub steps: Vec<(StepKind, Head)>,
}

fn step_kind_byte(k: StepKind) -> u8 {
    match k {
        StepKind::Extend => 0,
        StepKind::Switch => 1,
        StepKind::Publish => 2,
    }
}

fn step_kind(b: u8, what: &'static str) -> Result<StepKind> {
    match b {
        0 => Ok(StepKind::Extend),
        1 => Ok(StepKind::Switch),
        2 => Ok(StepKind::Publish),
        _ => Err(corrupt(what)),
    }
}

impl CommitRec {
    /// The commit log records this commit adds: its steps, then (unless it
    /// is a checkpoint) its publish record.
    pub(crate) fn records(&self) -> Vec<StepRecord> {
        let record = |index: usize, kind: StepKind, head: Head| StepRecord {
            id: StepId { txn: self.txn, index: u32::try_from(index).unwrap_or(u32::MAX) },
            kind,
            head,
            local_hash: self.local_hash,
            digest: self.digest,
        };
        let mut out: Vec<StepRecord> = self.steps.iter().enumerate().map(|(i, (kind, head))| record(i, *kind, *head)).collect();
        if !self.checkpoint {
            out.push(record(self.steps.len(), StepKind::Publish, self.head));
        }
        out
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(COMMIT_FIXED + self.steps.len() * STEP_LEN);
        b.extend_from_slice(&self.txn.to_le_bytes());
        b.extend_from_slice(&self.first_frame.to_le_bytes());
        b.extend_from_slice(&self.frames.to_le_bytes());
        b.extend_from_slice(&self.chain.to_le_bytes());
        b.push(u8::from(self.checkpoint));
        put_head(&mut b, &self.head);
        put_hash(&mut b, &self.local_hash);
        put_hash(&mut b, &self.digest);
        b.extend_from_slice(&(self.steps.len() as u32).to_le_bytes());
        for (k, h) in &self.steps {
            b.push(step_kind_byte(*k));
            put_head(&mut b, h);
        }
        b
    }

    pub(crate) fn decode(content: &[u8]) -> Result<CommitRec> {
        const W: &str = "commit frame";
        let mut r = Rd::new(content, W);
        let txn = r.u64()?;
        let first_frame = r.u64()?;
        let frames = r.u32()?;
        let chain = r.u32()?;
        let checkpoint = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt(W)),
        };
        let head = read_head(&mut r, txn)?;
        let local_hash = r.hash()?;
        let digest = r.hash()?;
        let n = r.u32()? as usize;
        if n > content.len() / STEP_LEN {
            return Err(corrupt(W));
        }
        let mut steps = Vec::with_capacity(n);
        for _ in 0..n {
            let k = step_kind(r.u8()?, W)?;
            if k == StepKind::Publish {
                return Err(corrupt(W));
            }
            steps.push((k, read_head(&mut r, txn)?));
        }
        let pad = content.len() - r.p;
        if pad >= SECTOR as usize || r.take(pad)?.iter().any(|b| *b != 0) {
            return Err(corrupt(W));
        }
        Ok(CommitRec {
            txn,
            first_frame,
            frames,
            chain,
            checkpoint,
            head,
            local_hash,
            digest,
            steps,
        })
    }
}

/// Appends a commit frame for a frame area starting at file offset `base`,
/// padded with zeros so the transaction ends on a sector boundary: the next
/// transaction never writes into a sector that holds committed bytes.
pub(crate) fn put_commit_frame(out: &mut Vec<u8>, base: u64, rec: &CommitRec) -> u32 {
    let mut content = rec.encode();
    let end = base + (out.len() + HDR + content.len()) as u64;
    let pad = (SECTOR - end % SECTOR) % SECTOR;
    content.resize(content.len() + pad as usize, 0);
    put_frame(out, 0, META_COMMIT, &[], &content)
}

const LOG_REC_LEN: usize = 8 + 4 + 1 + 8 + 72 + 32 + 32;

pub(crate) fn put_log_rec(out: &mut Vec<u8>, rec: &StepRecord) {
    out.extend_from_slice(&rec.id.txn.to_le_bytes());
    out.extend_from_slice(&rec.id.index.to_le_bytes());
    out.push(step_kind_byte(rec.kind));
    out.extend_from_slice(&rec.head.txn.to_le_bytes());
    put_head(out, &rec.head);
    put_hash(out, &rec.local_hash);
    put_hash(out, &rec.digest);
}

fn read_log_rec(r: &mut Rd<'_>) -> Result<StepRecord> {
    let txn = r.u64()?;
    let index = r.u32()?;
    let kind = step_kind(r.u8()?, "log record")?;
    let head_txn = r.u64()?;
    let head = read_head(r, head_txn)?;
    Ok(StepRecord {
        id: StepId { txn, index },
        kind,
        head,
        local_hash: r.hash()?,
        digest: r.hash()?,
    })
}

fn decode_log(content: &[u8]) -> Result<Vec<StepRecord>> {
    if !content.len().is_multiple_of(LOG_REC_LEN) {
        return Err(corrupt("log frame"));
    }
    let mut r = Rd::new(content, "log frame");
    let mut out = Vec::with_capacity(content.len() / LOG_REC_LEN);
    while !r.done() {
        out.push(read_log_rec(&mut r)?);
    }
    Ok(out)
}

/// Splits log records into frame contents.
pub(crate) fn log_chunks(log: &[StepRecord]) -> Vec<Vec<u8>> {
    let per = (FRAME_TARGET / LOG_REC_LEN).max(1);
    log.chunks(per)
        .map(|c| {
            let mut b = Vec::with_capacity(c.len() * LOG_REC_LEN);
            for rec in c {
                put_log_rec(&mut b, rec);
            }
            b
        })
        .collect()
}

// ---------------------------------------------------------------- key-value operations

fn put_tag(out: &mut Vec<u8>, space: Kv) {
    let t = match space {
        Kv::Loc => 0,
        Kv::History => 1,
        Kv::SeqCommit => 2,
        Kv::TimeSeq => 3,
        Kv::SessionIdx => 4,
        Kv::FieldWrites => 5,
        Kv::SessionStatus => 6,
        Kv::Tombstones => 7,
        Kv::Dict => 8,
        Kv::IndexMeta => 9,
        Kv::Upper(id) => {
            out.push(10);
            out.extend_from_slice(&id.to_le_bytes());
            return;
        }
    };
    out.push(t);
}

fn read_tag(r: &mut Rd<'_>) -> Result<Kv> {
    Ok(match r.u8()? {
        1 => Kv::History,
        2 => Kv::SeqCommit,
        3 => Kv::TimeSeq,
        4 => Kv::SessionIdx,
        5 => Kv::FieldWrites,
        6 => Kv::SessionStatus,
        7 => Kv::Tombstones,
        8 => Kv::Dict,
        9 => Kv::IndexMeta,
        10 => Kv::Upper(r.u16()?),
        _ => return Err(corrupt("key-value table tag")),
    })
}

pub(crate) type KvOp = (Kv, Vec<u8>, Option<Bytes>);

pub(crate) fn put_kv(out: &mut Vec<u8>, space: Kv, key: &[u8], val: Option<&[u8]>) {
    put_tag(out, space);
    put_bytes(out, key);
    match val {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            put_bytes(out, v);
        }
    }
}

fn decode_kv(content: &[u8]) -> Result<Vec<KvOp>> {
    let mut r = Rd::new(content, "key-value frame");
    let mut out = Vec::new();
    while !r.done() {
        let space = read_tag(&mut r)?;
        let key = r.bytes()?.to_vec();
        let val = match r.u8()? {
            0 => None,
            1 => Some(Bytes::from(r.bytes()?)),
            _ => return Err(corrupt("key-value frame")),
        };
        out.push((space, key, val));
    }
    Ok(out)
}

/// Cuts key-value operations into frame contents.
pub(crate) struct KvChunker {
    cur: Vec<u8>,
    pub done: Vec<Vec<u8>>,
}

impl KvChunker {
    pub(crate) fn new() -> Self {
        Self {
            cur: Vec::new(),
            done: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, space: Kv, key: &[u8], val: Option<&[u8]>) {
        put_kv(&mut self.cur, space, key, val);
        if self.cur.len() >= FRAME_TARGET {
            self.done.push(std::mem::take(&mut self.cur));
        }
    }

    pub(crate) fn finish(mut self) -> Vec<Vec<u8>> {
        if !self.cur.is_empty() {
            self.done.push(self.cur);
        }
        self.done
    }
}

// ---------------------------------------------------------------- index

/// Everything a reader needs at one transaction. Object bytes stay in the
/// file; key-value tables and the commit log are held in memory.
#[derive(Clone, Debug, Default)]
pub(crate) struct Index {
    /// Whether a commit frame has been applied.
    pub loaded: bool,
    pub store_uuid: [u8; 16],
    pub genesis: Hash,
    pub generation: u64,
    pub source: Option<(u64, u64)>,
    pub txn: u64,
    pub log_len: u64,
    pub head_frame: u64,
    pub commit_crc: u32,
    pub head: Head,
    pub local: Arc<LocalState>,
    pub local_hash: Hash,
    pub(super) objects: Ordered<Hash, Loc>,
    pub(super) kv: KvTables,
    // Ordinals preserve the on-disk record sequence, including checkpoints.
    pub(super) log: Ordered<usize, StepRecord>,
}

impl Index {
    pub(crate) fn empty(sb: &Superblock) -> Index {
        Index {
            store_uuid: sb.store_uuid,
            genesis: sb.genesis,
            generation: sb.generation,
            log_len: LOG_START,
            ..Index::default()
        }
    }

    /// Adopts the identity fields of the slot that was chosen.
    pub(crate) fn adopt(&mut self, sb: &Superblock) {
        self.store_uuid = sb.store_uuid;
        self.genesis = sb.genesis;
        self.generation = sb.generation;
        self.source = sb.source;
    }

    pub(crate) fn apply(&mut self, t: &ParsedTxn) {
        for (h, loc) in &t.objects {
            let keep_masked = self
                .objects
                .get(h)
                .is_some_and(|old| old.repr == Repr::Masked && loc.repr == Repr::Full);
            if !keep_masked {
                self.objects.insert(*h, *loc);
            }
        }
        for (space, k, v) in &t.kv {
            match v {
                Some(v) => {
                    self.kv.entry(*space).or_default().insert(Bytes::from(k.as_slice()), v.clone());
                }
                None => {
                    if let Some(m) = self.kv.get_mut(space) {
                        m.remove(k.as_slice());
                        if m.is_empty() {
                            self.kv.remove(space);
                        }
                    }
                }
            }
        }
        for record in &t.log {
            self.log.insert(self.log.len(), *record);
        }
        let c = &t.commit;
        for record in c.records() {
            self.log.insert(self.log.len(), record);
        }
        self.head = c.head;
        self.txn = c.txn;
        self.local_hash = c.local_hash;
        if let Some(l) = &t.local {
            self.local = l.clone();
        }
        self.log_len = t.end;
        self.head_frame = t.commit_off;
        self.commit_crc = t.commit_crc;
        self.loaded = true;
    }

    /// Same visible state (identity fields aside).
    pub(crate) fn same_state(&self, o: &Index) -> bool {
        self.txn == o.txn
            && self.log_len == o.log_len
            && self.head == o.head
            && self.local_hash == o.local_hash
            && *self.local == *o.local
            && self.objects == o.objects
            && self.kv == o.kv
            && self.log == o.log
    }
}

/// One complete transaction read from the log.
#[derive(Debug)]
pub(crate) struct ParsedTxn {
    pub commit: CommitRec,
    pub commit_off: u64,
    pub commit_crc: u32,
    pub end: u64,
    pub objects: Vec<(Hash, Loc)>,
    pub kv: Vec<KvOp>,
    pub log: Vec<StepRecord>,
    /// The new local state, when it changed.
    pub local: Option<Arc<LocalState>>,
}

/// How much a parse checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Check {
    /// CRCs, frame structure, and the commit chain only.
    Crc,
    /// Also every object hash and every local state.
    Hashes,
}

#[derive(Default)]
pub(crate) struct ParseOut {
    pub txns: Vec<ParsedTxn>,
    pub err: Option<Error>,
    pub frames: u64,
}

struct Chunks<'f, F: ?Sized> {
    f: &'f F,
    to: u64,
    at: u64,
    buf: Vec<u8>,
}

impl<F: VfsFile + ?Sized> Chunks<'_, F> {
    fn get(&mut self, off: u64, n: usize) -> Result<&[u8]> {
        let have = off >= self.at && off + n as u64 <= self.at + self.buf.len() as u64;
        if !have {
            let left = usize::try_from(self.to.saturating_sub(off)).unwrap_or(usize::MAX);
            let want = READ_CHUNK.min(left).max(n);
            self.buf.resize(want, 0);
            self.f
                .read_exact_at(&mut self.buf, off)
                .map_err(|e| eof_is_corrupt(e, "log is shorter than its committed length"))?;
            self.at = off;
        }
        let s = usize::try_from(off - self.at).unwrap_or(usize::MAX);
        self.buf.get(s..s + n).ok_or_else(|| corrupt("log read"))
    }
}

/// Reads complete transactions from `base.log_len` up to `to`, stopping at
/// the first damaged or incomplete one.
pub(crate) fn parse<F: VfsFile + ?Sized>(f: &F, hasher: &dyn ObjectHasher, base: &Index, to: u64, check: Check) -> ParseOut {
    let mut out = ParseOut::default();
    if to > base.log_len
        && let Err(e) = parse_into(f, hasher, base, to, check, false, &mut out)
    {
        out.err = Some(e);
    }
    out
}

/// The first committed transaction's checkpoint, read without the sidecar.
pub(crate) fn first_checkpoint<F: VfsFile + ?Sized>(f: &F, hasher: &dyn ObjectHasher, to: u64) -> Result<Option<ParsedTxn>> {
    let base = Index { log_len: LOG_START, ..Index::default() };
    let mut out = ParseOut::default();
    parse_into(f, hasher, &base, to, Check::Hashes, true, &mut out)?;
    Ok(out.txns.pop().filter(|t| t.commit.checkpoint))
}

#[derive(Default)]
struct Pending {
    start: u64,
    crcs: Vec<u32>,
    objects: Vec<(Hash, Loc)>,
    kv: Vec<KvOp>,
    log: Vec<StepRecord>,
}

fn parse_into<F: VfsFile + ?Sized>(f: &F, hasher: &dyn ObjectHasher, base: &Index, to: u64, check: Check, first_only: bool, out: &mut ParseOut) -> Result<()> {
    let mut rd = Chunks {
        f,
        to,
        at: 0,
        buf: Vec::new(),
    };
    let mut pos = base.log_len;
    let mut prev = base.loaded.then_some(base.txn);
    let mut cur_local = if base.loaded { base.local_hash } else { Hash::ZERO };
    let mut locals: BTreeMap<Hash, Loc> = BTreeMap::new();
    let mut t = Pending {
        start: pos,
        ..Pending::default()
    };
    while pos < to {
        let fh = frame_head(rd.get(pos, HDR)?)?;
        let total = HDR as u64 + u64::from(fh.len);
        let end = pos + total;
        if end > to {
            return Err(corrupt("frame crosses the committed length"));
        }
        let bounded = if fh.kind == 0 {
            fh.len <= MAX_META_FRAME
        } else {
            let repr = if fh.codec == CODEC_MASKED { Repr::Masked } else { Repr::Full };
            check_object(ObjKind(fh.kind), repr, fh.len as usize).is_ok()
        };
        if !bounded {
            return Err(corrupt("frame length"));
        }
        let frame = rd.get(pos, total as usize)?;
        if crc32c(frame.get(4..).unwrap_or_default()) != fh.crc {
            return Err(corrupt("frame checksum"));
        }
        if fh.raw_len != fh.len {
            return Err(corrupt("frame length"));
        }
        let content = frame.get(HDR..).unwrap_or_default();
        out.frames += 1;
        #[cfg(feature = "fault-injection")]
        super::growth_probe::record(|w| w.parsed_frames += 1);
        if fh.kind != 0 {
            let kind = ObjKind(fh.kind);
            let repr = match fh.codec {
                0 => Repr::Full,
                CODEC_MASKED => Repr::Masked,
                _ => return Err(corrupt("frame codec")),
            };
            check_object(kind, repr, content.len()).map_err(|_| corrupt("object frame"))?;
            let h = match check {
                Check::Hashes => {
                    #[cfg(feature = "fault-injection")]
                    super::growth_probe::record(|w| w.object_hashes += 1);
                    let h = match repr {
                        Repr::Full => hasher.full(kind, content),
                        Repr::Masked => hasher.masked(kind, content),
                    }
                    .map_err(|_| corrupt("object hash"))?;
                    if h.0.get(..16) != Some(&fh.prefix[..]) {
                        return Err(corrupt("object hash prefix"));
                    }
                    h
                }
                Check::Crc => {
                    let mut h = [0u8; 32];
                    for (d, s) in h.iter_mut().zip(fh.prefix) {
                        *d = s;
                    }
                    Hash(h)
                }
            };
            let loc = Loc {
                off: pos,
                len: fh.len,
                kind,
                repr,
            };
            if kind == ObjKind::LOCAL_STATE && repr == Repr::Full {
                locals.insert(h, loc);
            }
            t.objects.push((h, loc));
            t.crcs.push(fh.crc);
        } else {
            if fh.prefix != [0; 16] {
                return Err(corrupt("meta frame"));
            }
            match fh.codec {
                META_KV => {
                    t.kv.extend(decode_kv(content)?);
                    t.crcs.push(fh.crc);
                }
                META_LOG => {
                    t.log.extend(decode_log(content)?);
                    t.crcs.push(fh.crc);
                }
                META_COMMIT => {
                    let c = CommitRec::decode(content)?;
                    if prev.is_some_and(|p| c.txn != p.wrapping_add(1)) {
                        return Err(corrupt("commit order"));
                    }
                    if c.first_frame != t.start || c.frames as usize != t.crcs.len() || chain_crc(&t.crcs) != c.chain {
                        return Err(corrupt("commit frame chain"));
                    }
                    if (c.checkpoint && !c.steps.is_empty()) || (!c.checkpoint && !t.log.is_empty()) {
                        return Err(corrupt("commit frame"));
                    }
                    if c.checkpoint && prev.is_some() {
                        return Err(corrupt("checkpoint inside the log"));
                    }
                    if check == Check::Hashes && !c.checkpoint && txn_digest(&t.objects, &t.kv, &c) != c.digest {
                        return Err(corrupt("transaction digest"));
                    }
                    let local = if check == Check::Hashes && c.local_hash != cur_local {
                        let loc = locals
                            .get(&c.local_hash)
                            .or_else(|| base.objects.get(&c.local_hash))
                            .ok_or_else(|| corrupt("local state object is missing"))?;
                        let bytes = read_object(f, loc, &c.local_hash, hasher)?;
                        Some(Arc::new(LocalState::decode(&bytes)?))
                    } else {
                        None
                    };
                    cur_local = c.local_hash;
                    prev = Some(c.txn);
                    let done = std::mem::take(&mut t);
                    out.txns.push(ParsedTxn {
                        commit: c,
                        commit_off: pos,
                        commit_crc: fh.crc,
                        end,
                        objects: done.objects,
                        kv: done.kv,
                        log: done.log,
                        local,
                    });
                    if first_only {
                        return Ok(());
                    }
                    t.start = end;
                }
                _ => return Err(corrupt("frame type")),
            }
        }
        pos = end;
    }
    if !t.crcs.is_empty() {
        return Err(corrupt("frames after the last commit"));
    }
    Ok(())
}

/// Checks, without any index, the transaction a slot publishes: the commit
/// frame at its head offset ends exactly at its committed length, matches
/// its txn, head, and local state, and every frame of the transaction has a
/// good CRC and belongs to the commit chain. `Ok(false)` for damage.
pub(crate) fn check_tail<F: VfsFile + ?Sized>(f: &F, c: &Superblock) -> Result<bool> {
    #[cfg(feature = "fault-injection")]
    super::growth_probe::record(|w| w.tail_checks += 1);
    let head = read_upto(f, c.head_frame, HDR)?;
    let Ok(fh) = frame_head(&head) else { return Ok(false) };
    if fh.kind != 0 || fh.codec != META_COMMIT || fh.len > MAX_META_FRAME {
        return Ok(false);
    }
    if c.head_frame + HDR as u64 + u64::from(fh.len) != c.log_len {
        return Ok(false);
    }
    let frame = read_upto(f, c.head_frame, HDR + fh.len as usize)?;
    if frame.len() != HDR + fh.len as usize || crc32c(frame.get(4..).unwrap_or_default()) != fh.crc {
        return Ok(false);
    }
    let Ok(rec) = CommitRec::decode(frame.get(HDR..).unwrap_or_default()) else { return Ok(false) };
    if rec.txn != c.txn || rec.head != c.head() || rec.local_hash != c.local_hash {
        return Ok(false);
    }
    if rec.first_frame < LOG_START || rec.first_frame > c.head_frame {
        return Ok(false);
    }
    // Every frame takes at least a header, so a count the bytes before the
    // commit frame cannot hold is damage, found before it sizes anything.
    if u64::from(rec.frames) > (c.head_frame - rec.first_frame) / HDR as u64 {
        return Ok(false);
    }
    // Grown as frames are read: the span above follows the file's apparent
    // length, which a sparse file makes large without the bytes to back it.
    let mut crcs = Vec::new();
    let mut rd = Chunks {
        f,
        to: c.head_frame,
        at: 0,
        buf: Vec::new(),
    };
    let mut pos = rec.first_frame;
    while pos < c.head_frame {
        let Ok(h) = rd.get(pos, HDR).and_then(frame_head) else { return Ok(false) };
        let end = pos + HDR as u64 + u64::from(h.len);
        if end > c.head_frame || h.len > MAX_META_FRAME.max(64 << 20) {
            return Ok(false);
        }
        let Ok(b) = rd.get(pos, HDR + h.len as usize) else { return Ok(false) };
        if crc32c(b.get(4..).unwrap_or_default()) != h.crc {
            return Ok(false);
        }
        crcs.push(h.crc);
        pos = end;
    }
    Ok(crcs.len() == rec.frames as usize && chain_crc(&crcs) == rec.chain)
}

/// Whether the head commit object of `c` is stored, right, and (with a
/// decoder) names the slot's root and time.
fn head_ok<F: VfsFile + ?Sized>(
    f: &F,
    hasher: &dyn ObjectHasher,
    decoder: Option<&dyn CommitDecoder>,
    base: &Index,
    parsed: &[ParsedTxn],
    c: &Superblock,
) -> Result<bool> {
    if c.head_commit == Hash::ZERO {
        return Ok(true);
    }
    let loc = parsed
        .iter()
        .rev()
        .find_map(|t| t.objects.iter().rev().find(|(h, _)| *h == c.head_commit).map(|(_, l)| *l))
        .or_else(|| base.objects.get(&c.head_commit).copied());
    let Some(loc) = loc else { return Ok(false) };
    if loc.kind != ObjKind::COMMIT || loc.repr != Repr::Full {
        return Ok(false);
    }
    let bytes = match read_object(f, &loc, &c.head_commit, hasher) {
        Ok(b) => b,
        Err(Error::Corrupt { .. }) => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Some(d) = decoder {
        match d.decode(&bytes) {
            Ok(info) if info.db_root == c.db_root && info.time_ms == c.time_ms => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The [TxnDigest] of a parsed transaction, from its frames.
fn txn_digest(objects: &[(Hash, Loc)], kv: &[KvOp], c: &CommitRec) -> Hash {
    let mut objs: Vec<&(Hash, Loc)> = objects.iter().filter(|(_, l)| l.kind != ObjKind::LOCAL_STATE).collect();
    objs.sort_by_key(|(h, _)| *h);
    let mut d = TxnDigest::new(c.txn);
    for (h, l) in objs {
        d.object(h, l.kind, l.repr);
    }
    for (space, k, v) in kv {
        d.kv(*space, k, v.as_deref());
    }
    for (kind, h) in &c.steps {
        d.step(*kind, h);
    }
    d.finish(&c.head, &c.local_hash)
}

/// Picks the newest slot the log supports: its commit frame ends a
/// transaction that parsed cleanly (or, for the transaction `base` already
/// holds, passes [`check_tail`]), head and local state agree, and the head
/// commit object is stored and matches. Returns how many parsed
/// transactions to apply and the slot.
pub(crate) fn choose<F: VfsFile + ?Sized>(
    f: &F,
    hasher: &dyn ObjectHasher,
    decoder: Option<&dyn CommitDecoder>,
    base: &Index,
    parsed: &[ParsedTxn],
    cands: &[Superblock],
) -> Result<Option<(usize, Superblock)>> {
    for c in cands {
        if base.loaded && c.txn <= base.txn {
            let same = c.txn == base.txn
                && c.log_len == base.log_len
                && c.head_frame == base.head_frame
                && c.head() == base.head
                && c.local_hash == base.local_hash;
            if same && check_tail(f, c)? && head_ok(f, hasher, decoder, base, &[], c)? {
                return Ok(Some((0, *c)));
            }
            continue;
        }
        let Some(k) = parsed
            .iter()
            .position(|t| t.commit.txn == c.txn && t.end == c.log_len && t.commit_off == c.head_frame)
        else {
            continue;
        };
        let Some(last) = parsed.get(k) else { continue };
        if last.commit.head != c.head() || last.commit.local_hash != c.local_hash {
            continue;
        }
        if head_ok(f, hasher, decoder, base, parsed.get(..=k).unwrap_or_default(), c)? {
            return Ok(Some((k + 1, *c)));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------- .vidx

/// Where a `.vidx` file ends, as last written or read: enough to append the
/// next record without reading the file again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct VidxTail {
    /// Bytes of the base snapshot.
    pub base_len: u64,
    /// Bytes of the base and the records after it.
    pub len: u64,
    /// The CRC those bytes end with: the base's or the last record's.
    pub crc: u32,
    /// Transaction the index is at after those bytes.
    pub txn: u64,
}

/// The base snapshot of `ix` and where it ends.
pub(crate) fn encode_vidx(ix: &Index) -> (Vec<u8>, VidxTail) {
    #[cfg(feature = "fault-injection")]
    super::growth_probe::record(|w| w.sidecar_bases += 1);
    let mut b = Vec::with_capacity(256 + ix.objects.len() * 46 + ix.log.len() * LOG_REC_LEN);
    b.extend_from_slice(IX_MAGIC);
    b.extend_from_slice(&IX_FORMAT.0.to_le_bytes());
    b.extend_from_slice(&IX_FORMAT.1.to_le_bytes());
    b.extend_from_slice(&ix.store_uuid);
    b.extend_from_slice(&ix.generation.to_le_bytes());
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&ix.txn.to_le_bytes());
    b.extend_from_slice(&ix.log_len.to_le_bytes());
    b.extend_from_slice(&ix.head_frame.to_le_bytes());
    b.extend_from_slice(&ix.commit_crc.to_le_bytes());
    put_head(&mut b, &ix.head);
    put_hash(&mut b, &ix.local_hash);
    varint::encode_u64(ix.objects.len() as u64, &mut b);
    for (h, l) in ix.objects.iter() {
        put_loc(&mut b, h, l);
    }
    let n: usize = ix.kv.values().map(Ordered::len).sum();
    varint::encode_u64(n as u64, &mut b);
    for (space, m) in &ix.kv {
        for (k, v) in m.iter() {
            put_kv(&mut b, *space, k, Some(v));
        }
    }
    varint::encode_u64(ix.log.len() as u64, &mut b);
    for (_, rec) in ix.log.iter() {
        put_log_rec(&mut b, rec);
    }
    let base_len = b.len() as u64 + 4;
    if let Some(d) = b.get_mut(IX_HEAD - 8..IX_HEAD) {
        d.copy_from_slice(&base_len.to_le_bytes());
    }
    let crc = crc32c(&b);
    b.extend_from_slice(&crc.to_le_bytes());
    let tail = VidxTail {
        base_len,
        len: base_len,
        crc,
        txn: ix.txn,
    };
    (b, tail)
}

fn put_loc(b: &mut Vec<u8>, h: &Hash, l: &Loc) {
    put_hash(b, h);
    b.extend_from_slice(&l.off.to_le_bytes());
    b.extend_from_slice(&l.len.to_le_bytes());
    b.push(l.kind.0);
    b.push(codec_of(l.repr));
}

fn read_loc(r: &mut Rd<'_>) -> Result<(Hash, Loc)> {
    let h = r.hash()?;
    let off = r.u64()?;
    let len = r.u32()?;
    let kind = ObjKind(r.u8()?);
    let repr = match r.u8()? {
        0 => Repr::Full,
        CODEC_MASKED => Repr::Masked,
        _ => return Err(r.bad()),
    };
    Ok((h, Loc { off, len, kind, repr }))
}

/// Whether the `.vidx` entry `loc` names a frame inside the log before
/// `end` that is no longer than an object of its kind may be: an entry
/// stands for bytes of the log, and a read reserves its length.
fn loc_within(loc: &Loc, end: u64) -> bool {
    loc.off >= LOG_START
        && loc.off.checked_add(HDR as u64 + u64::from(loc.len)).is_some_and(|e| e <= end)
        && check_object(loc.kind, loc.repr, loc.len as usize).is_ok()
}

/// The record that appends transaction `t` after bytes ending in `prev`,
/// and the CRC it ends with.
pub(crate) fn encode_vidx_record(t: &ParsedTxn, prev: u32) -> (Vec<u8>, u32) {
    let mut b = vec![0u8; 4];
    b.extend_from_slice(&t.end.to_le_bytes());
    b.extend_from_slice(&t.commit_off.to_le_bytes());
    b.extend_from_slice(&t.commit_crc.to_le_bytes());
    put_bytes(&mut b, &t.commit.encode());
    varint::encode_u64(t.objects.len() as u64, &mut b);
    for (h, l) in &t.objects {
        put_loc(&mut b, h, l);
    }
    varint::encode_u64(t.kv.len() as u64, &mut b);
    for (space, k, v) in &t.kv {
        put_kv(&mut b, *space, k, v.as_deref());
    }
    let body = (b.len() - 4) as u32;
    if let Some(d) = b.get_mut(..4) {
        d.copy_from_slice(&body.to_le_bytes());
    }
    let crc = crc32c_append(prev, &b);
    b.extend_from_slice(&crc.to_le_bytes());
    (b, crc)
}

/// The record at `b[pos..]` that follows bytes ending in `prev` and
/// publishes `txn`: the transaction, where the next record starts, and its
/// CRC. `Ok(None)` when the bytes end inside the record.
fn next_record(b: &[u8], pos: usize, prev: u32, txn: u64) -> Result<Option<(ParsedTxn, usize, u32)>> {
    const W: &str = "index file record";
    let rest = b.get(pos..).unwrap_or_default();
    let word = |b: &[u8]| <[u8; 4]>::try_from(b).map(u32::from_le_bytes).map_err(|_| corrupt(W));
    let Some(len) = rest.get(..4) else { return Ok(None) };
    let len = word(len)? as usize;
    let Some(total) = len.checked_add(8) else { return Ok(None) };
    let (Some(rec), Some(stored)) = (rest.get(..4 + len), rest.get(4 + len..total)) else {
        return Ok(None);
    };
    let crc = crc32c_append(prev, rec);
    if crc != word(stored)? {
        return Err(corrupt(W));
    }
    let mut r = Rd::new(rec.get(4..).unwrap_or_default(), W);
    let end = r.u64()?;
    let commit_off = r.u64()?;
    let commit_crc = r.u32()?;
    let commit = CommitRec::decode(r.bytes()?)?;
    if commit.txn != txn || commit.checkpoint || commit_off >= end {
        return Err(corrupt(W));
    }
    let n = r.count()?;
    let mut objects = Vec::with_capacity(n.min(rec.len() / 46));
    for _ in 0..n {
        objects.push(read_loc(&mut r)?);
    }
    let n = r.count()?;
    let mut kv = Vec::new();
    for _ in 0..n {
        let space = read_tag(&mut r)?;
        let key = r.bytes()?.to_vec();
        let val = match r.u8()? {
            0 => None,
            1 => Some(Bytes::from(r.bytes()?)),
            _ => return Err(corrupt(W)),
        };
        kv.push((space, key, val));
    }
    r.end()?;
    let t = ParsedTxn {
        commit,
        commit_off,
        commit_crc,
        end,
        objects,
        kv,
        log: Vec::new(),
        local: None,
    };
    Ok(Some((t, pos + total, crc)))
}

/// Decodes a `.vidx` of this store and generation: the base, then every
/// record whose transaction ends within `max_len`. The local state is left
/// empty for the caller to load from its object.
pub(crate) fn decode_vidx(b: &[u8], uuid: &[u8; 16], generation: u64, genesis: Hash, max_len: u64) -> Result<(Index, VidxTail)> {
    const W: &str = "index file";
    let mut h = Rd::new(b.get(..IX_HEAD).ok_or_else(|| corrupt(W))?, W);
    if h.take(8)? != IX_MAGIC || (h.u16()?, h.u16()?) != IX_FORMAT || h.take(16)? != uuid || h.u64()? != generation {
        return Err(corrupt(W));
    }
    let base_len = h.u64()?;
    let base = usize::try_from(base_len)
        .ok()
        .filter(|n| *n >= IX_HEAD + 4)
        .and_then(|n| b.get(..n))
        .ok_or_else(|| corrupt(W))?;
    let body_len = base.len() - 4;
    let body = base.get(..body_len).unwrap_or_default();
    let crc = Rd::new(base.get(body_len..).unwrap_or_default(), W).u32()?;
    if crc != crc32c(body) {
        return Err(corrupt(W));
    }
    let mut r = Rd::new(body.get(IX_HEAD..).unwrap_or_default(), W);
    let txn = r.u64()?;
    let mut ix = Index {
        loaded: true,
        store_uuid: *uuid,
        genesis,
        generation,
        txn,
        log_len: r.u64()?,
        head_frame: r.u64()?,
        commit_crc: r.u32()?,
        head: read_head(&mut r, txn)?,
        local_hash: r.hash()?,
        ..Index::default()
    };
    let n = r.count()?;
    for _ in 0..n {
        let (h, loc) = read_loc(&mut r)?;
        if !loc_within(&loc, ix.log_len) {
            return Err(corrupt(W));
        }
        ix.objects.insert(h, loc);
    }
    let n = r.count()?;
    for _ in 0..n {
        let space = read_tag(&mut r)?;
        let key = Bytes::from(r.bytes()?);
        if r.u8()? != 1 {
            return Err(corrupt(W));
        }
        let val = Bytes::from(r.bytes()?);
        ix.kv.entry(space).or_default().insert(key, val);
    }
    let n = r.count()?;
    for _ in 0..n {
        ix.log.insert(ix.log.len(), read_log_rec(&mut r)?);
    }
    r.end()?;
    let mut tail = VidxTail {
        base_len,
        len: base_len,
        crc,
        txn,
    };
    let mut pos = base.len();
    while let Some((t, next, crc)) = next_record(b, pos, tail.crc, tail.txn.wrapping_add(1))? {
        if t.commit_off < ix.log_len || t.objects.iter().any(|(_, loc)| !loc_within(loc, t.commit_off)) {
            return Err(corrupt(W));
        }
        if t.end > max_len {
            break;
        }
        ix.apply(&t);
        pos = next;
        tail = VidxTail {
            base_len,
            len: next as u64,
            crc,
            txn: t.commit.txn,
        };
    }
    Ok((ix, tail))
}

/// Where the open `.vidx` `f` ends now, if it still holds the bytes `known`
/// describes: the records other handles appended since are walked and
/// checked. `Ok(None)` when the file is not that file any more or its end
/// does not check out.
pub(crate) fn follow_vidx<F: VfsFile + ?Sized>(f: &F, known: VidxTail) -> Result<Option<VidxTail>> {
    let flen = f.len()?;
    if flen < known.len || known.len < 4 {
        return Ok(None);
    }
    let mut c = [0u8; 4];
    match f.read_exact_at(&mut c, known.len - 4) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    if u32::from_le_bytes(c) != known.crc {
        return Ok(None);
    }
    if flen == known.len {
        return Ok(Some(known));
    }
    let Ok(n) = usize::try_from(flen - known.len) else { return Ok(None) };
    if n > MAX_META_FRAME as usize {
        return Ok(None);
    }
    let rest = read_upto(f, known.len, n)?;
    let mut tail = known;
    let mut pos = 0usize;
    while pos < rest.len() {
        match next_record(&rest, pos, tail.crc, tail.txn.wrapping_add(1)) {
            Ok(Some((t, next, crc))) => {
                pos = next;
                tail.len = known.len + next as u64;
                tail.crc = crc;
                tail.txn = t.commit.txn;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(tail))
}
