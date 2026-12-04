// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Device pack state `VPS1` and the activation steps around it, including
//! the voided-fork floor rule.
//!
//! The file is the commit. Order: the pack bytes are durable, the new
//! state is written to a temporary name and synced, that name is renamed
//! onto `pack-state`, the directory is synced, and only then does a new
//! call observe the committed picture. A crash recovers by reading
//! `pack-state` only. After the rename, any error rereads that file; if
//! the reread fails, new calls use the built-in pack.
//!
//! Activation takes a pack [`crate::frozen::trust::adopt`] has already
//! admitted. The update lock is taken after the download and the full
//! verify; inside it the committed `pack-state` is read again and the pack
//! is admitted again against the newer of the caller's anchor floor and the
//! high anchor just read. A restart reads `pack-state` only, hashes the
//! whole body of the pack file it names, and compares the trailer Release
//! id, the length, and the stored slot. A file that fails is not served and
//! [`Device::needs_refetch`] says the next network candidate is verified in
//! full. The anchor floor never moves backward. The release position moves
//! backward only when a verified newer anchor reports [`Position::Voided`]
//! for the stored path, and then only to that `last_good`
//! ([`retreat_floor`]).
//!
//! `pack-state` is a file in a directory others may write. Its own path
//! cannot show that it is the newest: an older `pack-state` written back,
//! or none at all, looks like a device that never went further. What the
//! app keeps (the [`DeviceConfig`] floors, from [`Device::durable_anchor`]
//! and [`Device::durable_release`]) is what binds: a state whose path lacks
//! the kept release is not served and no pack before it installs, unless a
//! newer anchor in its trust file voids that release, and a missing or
//! unreadable `pack-state` while a
//! release is kept leaves [`Device::resume_blocked`] set. Without a kept
//! release, a state written back from an older release under the same
//! anchor is served. After each commit, pack files the state no longer
//! names and partial writes are deleted.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::crc32c::crc32c;
use crate::digest::Hash;
use crate::evidence::trust_bundle::{
    open_trust_bundle, seal_bytes, seal_from_bytes, BundleFault, TrustFloor, VerifiedBundle, MAX_TRUST_BUNDLE_LEN,
};
use crate::evidence::{position_status, AnchorView, Position, PublicKey, Role, Seal, MAX_SEAL_LEN};
use crate::frozen::trust::{self, adopt, judge, Adopted, Judgment, TrustFault};
use crate::frozen::verified::{TrustedInputs, Verified, verify_formal};

/// Magic of a device pack-state file.
pub const VPS1_MAGIC: [u8; 4] = *b"VPS1";
/// The one pack-state version.
pub const VPS1_VERSION: u16 = 1;
/// Durable name of the committed state. Recovery reads this and nothing else.
pub const STATE_NAME: &str = "pack-state";
/// Temporary name. Rename onto [`STATE_NAME`] is the commit.
pub const STATE_TEMP: &str = "pack-state.tmp";

/// A step that a durable directory can be told to fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// Taking the update lock.
    Lock,
    /// Sync of a pack file.
    PackSync,
    /// Sync of the temporary state file.
    StateTempSync,
    /// Rename of the temporary state onto [`STATE_NAME`].
    Rename,
    /// Sync of the directory after that rename.
    DirSync,
    /// Swap of the in-memory current pack, after the rename has committed.
    PointerSwap,
}

/// Why a pack-state operation was refused. [`StateFault::code`] is stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateFault {
    /// The file is shorter than the field being read.
    Truncated,
    /// Not `VPS1`.
    Magic,
    /// Not version 1.
    Version,
    /// Reserved is not 0.
    Reserved,
    /// The CRC-32C does not match.
    Crc,
    /// No release seal, or more seals than the file can hold.
    PathCount,
    /// `present` is not 0 or 1.
    Present,
    /// `present` is 0 but the slot is not all zeros.
    ZeroSlot,
    /// A seal is not the canonical eleven-field encoding.
    Seal,
    /// A pack slot does not match the release seal it names.
    PackSlot,
    /// The trust bundle was refused. The string is a trust or anchor code.
    Trust(&'static str),
    /// The release chain was refused. The string is a release code.
    Release(&'static str),
    /// A pack rule from [`adopt`](crate::frozen::trust::adopt). The string is its code.
    Pack(&'static str),
    /// A stored seal's signature does not verify.
    BadSignature,
    /// The stored seals are not one chain.
    Discontinuous,
    /// The first seal is not the caller's built-in seal.
    BuiltinMismatch,
    /// The anchor is below the caller's floor, or a different anchor at that seq.
    AnchorFloor,
    /// The candidate was staged against an older anchor than the one now committed.
    Stale,
    /// The pack file's frame, body hash, or release trailer does not match.
    Identity,
    /// `pack-state` has no committed bytes to rename.
    Missing,
    /// Another holder has the update lock.
    Locked,
    /// A real directory call failed. The string is the step.
    Io(&'static str),
    /// The directory was told to fail at this step.
    Injected(Cut),
    /// The engine's own full verification of a candidate pack refused it
    /// (the string is the failing gate or fault). Only the verified install
    /// entry returns this.
    Verify(&'static str),
}

impl StateFault {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            StateFault::Truncated => "vps1-truncated",
            StateFault::Magic => "vps1-magic",
            StateFault::Version => "vps1-version",
            StateFault::Reserved => "vps1-reserved",
            StateFault::Crc => "vps1-crc",
            StateFault::PathCount => "vps1-path-count",
            StateFault::Present => "vps1-present",
            StateFault::ZeroSlot => "vps1-zero-slot",
            StateFault::Seal => "vps1-seal",
            StateFault::PackSlot => "vps1-pack-slot",
            StateFault::Trust(c) | StateFault::Release(c) | StateFault::Pack(c) | StateFault::Verify(c) => c,
            StateFault::BadSignature => "vps1-bad-signature",
            StateFault::Discontinuous => "vps1-discontinuous",
            StateFault::BuiltinMismatch => "vps1-builtin",
            StateFault::AnchorFloor => "vps1-anchor-floor",
            StateFault::Stale => "vps1-stale",
            StateFault::Identity => "vps1-identity",
            StateFault::Missing => "vps1-missing",
            StateFault::Locked => "vps1-locked",
            StateFault::Io(step) => step,
            StateFault::Injected(Cut::Lock) => "cut-lock",
            StateFault::Injected(Cut::PackSync) => "cut-pack-sync",
            StateFault::Injected(Cut::StateTempSync) => "cut-state-sync",
            StateFault::Injected(Cut::Rename) => "cut-rename",
            StateFault::Injected(Cut::DirSync) => "cut-dir-sync",
            StateFault::Injected(Cut::PointerSwap) => "cut-pointer",
        }
    }
}

/// One installed pack: `(pack_hash, byte length, seq, seal_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackId {
    /// SHA-256 of the body.
    pub pack_hash: Hash,
    /// Length of the whole file.
    pub byte_len: u64,
    /// Release `seq`.
    pub seq: u64,
    /// Release `seal_id`.
    pub seal_id: Hash,
}

impl PackId {
    /// `<pack_hash hex>-<seal_id hex>`, 64 digits each, lower case.
    #[must_use]
    pub fn file_name(&self) -> String {
        pack_file_name(&self.pack_hash, &self.seal_id)
    }
}

/// `<pack_hash hex>-<seal_id hex>`.
#[must_use]
pub fn pack_file_name(pack_hash: &Hash, seal_id: &Hash) -> String {
    format!("{}-{}", pack_hash.to_hex(), seal_id.to_hex())
}

/// Decoded `VPS1` before it is checked against a trust bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackState {
    /// Highest anchor this file claims.
    pub high_anchor: (u64, Hash),
    /// The trust bundle, including its own CRC.
    pub trust: Vec<u8>,
    /// Release seals, the built-in seal first.
    pub path: Vec<Seal>,
    /// The pack a restart should prefer.
    pub current: Option<PackId>,
    /// The previous pack.
    pub backup: Option<PackId>,
}

/// What a restart is serving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// A pack, or the built-in pack while it is still good.
    Serving,
    /// The built-in pack is withdrawn or void from the first seal, and is still in use.
    BuiltinWithdrawn,
}

/// Which bytes the in-memory current handle points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoldKind {
    /// The program's built-in pack.
    Builtin,
    /// A pack file named by [`PackId::file_name`].
    Pack(PackId),
}

/// Which `pack-state` slot a pack file was named by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The pack a restart prefers.
    Current,
    /// The previous pack.
    Backup,
}

/// An `Arc` a call keeps. A later activation does not move this one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    /// What this call serves.
    pub kind: HoldKind,
    /// Increases each time the device publishes a new current pack.
    pub generation: u64,
}

/// A pack [`adopt`](crate::frozen::trust::adopt) has admitted, plus the bytes to store.
///
/// The fields stay private. [`Activation::open`] is the constructor, and the
/// update lock admits the same bytes again.
#[derive(Clone, Debug)]
pub struct Activation {
    adopted: Adopted,
    bytes: Vec<u8>,
    trust: Vec<u8>,
}

impl Activation {
    raw_pub! {
    /// Admits `pack` through [`adopt`](crate::frozen::trust::adopt) and checks the VPK 1.1 frame.
    /// Public with `raw` only: the install entry takes bytes.
    ///
    /// # Errors
    ///
    /// The frame, the trailer, or [`adopt`](crate::frozen::trust::adopt).
    pub fn open(
        judgment: &Judgment,
        path: &[Seal],
        pack: Vec<u8>,
        trust: Vec<u8>,
        after: u64,
    ) -> Result<Activation, StateFault> {
        let adopted = adopt(judgment, path, &pack, after).map_err(map_trust)?;
        bind_frame(&pack, &adopted, judgment)?;
        Ok(Activation { adopted, bytes: pack, trust })
    }
    }

    raw_pub! {
    /// [`Activation::open`], then ties the bytes to a pack that passed the
    /// full verify: the same body hash and the same header root. Public with
    /// `raw` only.
    ///
    /// # Errors
    ///
    /// As [`Activation::open`], and [`StateFault::Identity`] when `verified`
    /// is another pack.
    pub fn open_verified(
        judgment: &Judgment,
        path: &[Seal],
        pack: Vec<u8>,
        trust: Vec<u8>,
        after: u64,
        verified: &Verified,
    ) -> Result<Activation, StateFault> {
        let act = Activation::open(judgment, path, pack, trust, after)?;
        let root: [u8; 32] = act.bytes.get(20..52).and_then(|raw| raw.try_into().ok()).ok_or(StateFault::Identity)?;
        if verified.pack_hash() != act.adopted.pack_hash || verified.root() != Hash(root) {
            return Err(StateFault::Identity);
        }
        Ok(act)
    }
    }

    /// The admitted release identity.
    #[must_use]
    pub fn adopted(&self) -> Adopted {
        self.adopted
    }

    /// Formal pack bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Trust bundle this activation was admitted under.
    #[must_use]
    pub fn trust(&self) -> &[u8] {
        &self.trust
    }
}

/// A candidate staged before the update lock.
#[derive(Clone, Debug)]
pub struct Plan {
    activation: Activation,
    /// Anchor head the staging check used.
    staged_anchor: (u64, Hash),
    /// The trusted inputs the engine verified this pack against. `Some` only
    /// for a plan [`Device::install_bytes`] made; every step that admits the
    /// pack again (the update lock included) verifies it again against them.
    verify: Option<TrustedInputs>,
}

/// Caller pins. The built-in seal is the first path cell. It is not a network pack.
#[derive(Clone, Debug)]
pub struct DeviceConfig {
    /// Pinned genesis `anchor_id`.
    pub genesis: Hash,
    /// Built-in release seal. Its id is the caller's constant.
    pub builtin: Seal,
    /// Highest anchor the caller already accepts. `None` pins genesis only.
    pub anchor_floor: Option<(u64, Hash)>,
    /// Highest release `(seq, seal_id)` the caller already accepts, kept by
    /// the app beside the anchor floor ([`Device::durable_release`]). `None`
    /// before the first one. A stored `pack-state` whose path does not hold
    /// this release is a rollback and is not served, and no pack before it
    /// is installed, unless the trust file in use is under an anchor newer
    /// than [`DeviceConfig::anchor_floor`] (the genesis when that is `None`)
    /// that voids this release: it withdraws it, voids it on the device's
    /// own stored path, revokes every key that was a release key up to the
    /// pinned anchor with no cut or a cut below this `seq`, or its release
    /// chain holds another seal at this `seq` above a cut. A newer anchor
    /// that does none of these does not lift it. [`Device::durable_release`] is never handed out below it
    /// otherwise.
    pub release_floor: Option<(u64, Hash)>,
}

raw_pub! {
/// Directory the device commits through. Failures are injected with [`Cut`].
/// Public with `raw` only: the engine keeps its own directory
/// (`frozen::install::DeviceDir`).
pub trait Durable {
    /// Takes the update lock. One holder at a time; the OS or the test
    /// double lets go if the holder dies.
    ///
    /// # Errors
    ///
    /// [`StateFault::Locked`] when another holder has it, or
    /// [`StateFault::Injected`] when [`Cut::Lock`] is armed.
    fn lock(&mut self) -> Result<(), StateFault>;
    /// Lets go of the update lock. Does nothing when it is not held.
    fn unlock(&mut self);
    /// Reads a file. Missing is `None`.
    fn read(&self, name: &str) -> Option<Vec<u8>>;
    /// Reads a file and tells a missing one (`Ok(None)`) from one that is
    /// there and could not be read (`Err`): a boot treats only the first as
    /// a new device. The default cannot tell them apart.
    ///
    /// # Errors
    ///
    /// [`StateFault::Io`] when the file is there and does not read.
    fn read_state(&self, name: &str) -> Result<Option<Vec<u8>>, StateFault> {
        Ok(self.read(name))
    }
    /// Names of the files the device may sweep: pack files and their
    /// partial writes. The default lists none, so nothing is swept.
    fn list(&self) -> Vec<String> {
        Vec::new()
    }
    /// Deletes a pack file or a partial write. Missing is not an error.
    ///
    /// # Errors
    ///
    /// [`StateFault::Io`] when the file is there and does not go.
    fn delete(&mut self, name: &str) -> Result<(), StateFault> {
        let _ = name;
        Ok(())
    }
    /// Writes and syncs. `point` is the cut this write belongs to.
    ///
    /// # Errors
    ///
    /// [`StateFault::Injected`] when that cut is armed.
    fn write_sync(&mut self, name: &str, bytes: &[u8], point: Cut) -> Result<(), StateFault>;
    /// Renames `from` onto `to`. This is the state commit when `to` is [`STATE_NAME`].
    ///
    /// # Errors
    ///
    /// [`StateFault::Injected`] or [`StateFault::Missing`].
    fn rename(&mut self, from: &str, to: &str) -> Result<(), StateFault>;
    /// Syncs the directory after the rename.
    ///
    /// # Errors
    ///
    /// [`StateFault::Injected`].
    fn sync_dir(&mut self) -> Result<(), StateFault>;
    /// If `point` is armed, disarms it and returns true.
    fn consume_cut(&mut self, point: Cut) -> bool;
    /// Whether [`Durable::sync_dir`] makes a rename durable. A directory
    /// that cannot (no directory sync on the platform) never confirms an
    /// anchor durable ([`Device::durable_anchor`] stays `None`).
    fn syncs_dir(&self) -> bool {
        true
    }
}
}

raw_pub! {
/// In-memory directory. Modification time is recorded and never read by
/// [`Device`]. Public with `raw` only.
#[derive(Clone, Debug)]
pub struct MemDir {
    files: BTreeMap<String, (Vec<u8>, u64)>,
    clock: u64,
    cut: Option<Cut>,
    /// When set, the next directory sync ruins `pack-state` and fails.
    ruin_on_sync: bool,
    /// When set, the directory reports that it cannot sync.
    no_dir_sync: bool,
    /// Files that are there and do not read.
    unreadable: Vec<String>,
    locked: bool,
    ops: Vec<String>,
}
}

#[cfg_attr(not(feature = "raw"), allow(dead_code))]
impl MemDir {
    /// Empty directory.
    #[must_use]
    pub fn new() -> MemDir {
        MemDir {
            files: BTreeMap::new(),
            clock: 0,
            cut: None,
            ruin_on_sync: false,
            no_dir_sync: false,
            unreadable: Vec::new(),
            locked: false,
            ops: Vec::new(),
        }
    }

    /// From now on `name` is there and does not read (an I/O error), as
    /// [`Durable::read_state`] reports it; [`Durable::read`] returns `None`.
    pub fn make_unreadable(&mut self, name: &str) {
        self.unreadable.push(name.to_owned());
    }

    /// From now on the directory reports that it cannot sync (a platform
    /// with no directory sync): its sync calls succeed and confirm nothing.
    pub fn without_dir_sync(&mut self) {
        self.no_dir_sync = true;
    }

    /// Calls that changed the directory or the lock, in order:
    /// `lock`, `unlock`, `write:<name>`, `rename:<from>-><to>`, `sync-dir`.
    #[must_use]
    pub fn ops(&self) -> &[String] {
        &self.ops
    }

    /// Forgets the recorded calls.
    pub fn clear_ops(&mut self) {
        self.ops.clear();
    }

    /// Removes a file. A test double for a file that vanished.
    pub fn remove(&mut self, name: &str) {
        self.files.remove(name);
    }

    /// The next call that performs `cut` fails and does not change that file.
    pub fn arm(&mut self, cut: Cut) {
        self.cut = Some(cut);
    }

    /// The next directory sync flips the committed state and then fails.
    pub fn ruin_on_sync(&mut self) {
        self.ruin_on_sync = true;
    }

    /// Plants a file without going through a cut. `mtime` is whatever the test wants.
    pub fn insert(&mut self, name: &str, bytes: Vec<u8>, mtime: u64) {
        self.files.insert(name.to_owned(), (bytes, mtime));
    }

    /// Borrows a file.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.files.get(name).map(|(b, _)| b.as_slice())
    }

    /// Recorded modification time.
    #[must_use]
    pub fn mtime(&self, name: &str) -> Option<u64> {
        self.files.get(name).map(|(_, t)| *t)
    }
}

impl Default for MemDir {
    fn default() -> MemDir {
        MemDir::new()
    }
}

impl Durable for MemDir {
    fn lock(&mut self) -> Result<(), StateFault> {
        if self.consume_cut(Cut::Lock) {
            return Err(StateFault::Injected(Cut::Lock));
        }
        if self.locked {
            return Err(StateFault::Locked);
        }
        self.locked = true;
        self.ops.push("lock".to_owned());
        Ok(())
    }

    fn unlock(&mut self) {
        if self.locked {
            self.locked = false;
            self.ops.push("unlock".to_owned());
        }
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        if self.unreadable.iter().any(|bad| bad == name) {
            return None;
        }
        self.files.get(name).map(|(b, _)| b.clone())
    }

    fn read_state(&self, name: &str) -> Result<Option<Vec<u8>>, StateFault> {
        if self.unreadable.iter().any(|bad| bad == name) {
            return Err(StateFault::Io("io-read"));
        }
        Ok(self.read(name))
    }

    fn list(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }

    fn delete(&mut self, name: &str) -> Result<(), StateFault> {
        if self.files.remove(name).is_some() {
            self.ops.push(format!("delete:{name}"));
        }
        Ok(())
    }

    fn write_sync(&mut self, name: &str, bytes: &[u8], point: Cut) -> Result<(), StateFault> {
        if self.consume_cut(point) {
            return Err(StateFault::Injected(point));
        }
        self.clock += 1;
        self.files.insert(name.to_owned(), (bytes.to_vec(), self.clock));
        self.ops.push(format!("write:{name}"));
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), StateFault> {
        if self.consume_cut(Cut::Rename) {
            return Err(StateFault::Injected(Cut::Rename));
        }
        let Some((bytes, _)) = self.files.remove(from) else {
            return Err(StateFault::Missing);
        };
        self.clock += 1;
        self.files.insert(to.to_owned(), (bytes, self.clock));
        self.ops.push(format!("rename:{from}->{to}"));
        Ok(())
    }

    fn sync_dir(&mut self) -> Result<(), StateFault> {
        if self.ruin_on_sync {
            self.ruin_on_sync = false;
            if let Some((bytes, _)) = self.files.get_mut(STATE_NAME)
                && let Some(last) = bytes.last_mut()
            {
                *last ^= 0xff;
            }
            return Err(StateFault::Injected(Cut::DirSync));
        }
        if self.consume_cut(Cut::DirSync) {
            return Err(StateFault::Injected(Cut::DirSync));
        }
        self.ops.push("sync-dir".to_owned());
        Ok(())
    }

    fn consume_cut(&mut self, point: Cut) -> bool {
        if self.cut == Some(point) {
            self.cut = None;
            true
        } else {
            false
        }
    }

    fn syncs_dir(&self) -> bool {
        !self.no_dir_sync
    }
}

struct Base {
    high: Option<(u64, Hash)>,
    path: Vec<Seal>,
    current: Option<PackId>,
    backup: Option<PackId>,
    trust: Vec<u8>,
}

struct Accepted {
    high: (u64, Hash),
    trust: Vec<u8>,
    path: Vec<Seal>,
    current: Option<PackId>,
    backup: Option<PackId>,
    service: Service,
    /// The path lacks [`DeviceConfig::release_floor`] because this trust
    /// file voided it ([`behind_release_floor`]).
    floor_voided: bool,
}

impl Accepted {
    fn to_state(&self) -> PackState {
        PackState {
            high_anchor: self.high,
            trust: self.trust.clone(),
            path: self.path.clone(),
            current: self.current.clone(),
            backup: self.backup.clone(),
        }
    }
}

/// The device. The anchor floor starts at the caller's and only moves forward.
#[derive(Clone, Debug)]
pub struct Device {
    cfg: DeviceConfig,
    anchor_floor: Option<(u64, Hash)>,
    hold: Arc<Hold>,
    generation: u64,
    service: Service,
    path: Vec<Seal>,
    trust: Vec<u8>,
    current: Option<PackId>,
    backup: Option<PackId>,
    high: Option<(u64, Hash)>,
    /// The highest anchor of a `pack-state` this process confirmed durable
    /// under the update lock: what [`Device::durable_anchor`] hands out.
    durable_high: Option<(u64, Hash)>,
    /// The path head of that same `pack-state`: what
    /// [`Device::durable_release`] hands out.
    durable_release: Option<(u64, Hash)>,
    /// The served path lacks [`DeviceConfig::release_floor`] because its
    /// trust file voided that release.
    floor_voided: bool,
    /// Set when a restart, or a reread after rename, could not confirm a network pack.
    blocked: bool,
    /// Slots whose pack file failed the whole-body check at the last read.
    damaged: Vec<Slot>,
}

/// What a read of `pack-state` decided to serve.
struct Served {
    id: Option<PackId>,
    service: Service,
    damaged: Vec<Slot>,
}

impl Device {
    raw_pub! {
    /// Reads [`STATE_NAME`] only. A missing or bad file serves the built-in pack
    /// and keeps `cfg.anchor_floor`. Public with `raw` only
    /// (`frozen::install::DeviceDir::open` otherwise).
    #[must_use]
    pub fn boot(dir: &impl Durable, cfg: DeviceConfig) -> Device {
        let mut dev = Device::fresh(cfg);
        let bytes = match dir.read_state(STATE_NAME) {
            Ok(Some(bytes)) => bytes,
            // A file that is there and does not read is not a new device.
            Err(_) => {
                dev.serve_builtin();
                return dev;
            }
            // No file while the app holds a release past the built-in one:
            // the state was lost or removed. Served as built-in, and said so.
            Ok(None) => {
                dev.blocked = past_builtin(&dev.cfg);
                return dev;
            }
        };
        match accept_stored(&dev.cfg, dev.anchor_floor, &bytes) {
            Ok(accepted) => {
                let served = serve_stored(dir, &dev.cfg, dev.anchor_floor, &accepted);
                dev.install_memory(&accepted, served);
            }
            Err(_) => dev.serve_builtin(),
        }
        dev
    }
    }

    /// Anchor floor in force. Never lower than the floor `boot` was given.
    #[must_use]
    pub fn anchor_floor(&self) -> Option<(u64, Hash)> {
        self.anchor_floor
    }

    /// Highest anchor recorded after the last publish. `None` before the first one.
    ///
    /// This is the `pack-state` the device reads and verified, which is what
    /// it serves; it says nothing about durability. A rename whose directory
    /// sync failed, or a file a restart reads before any sync, may still be
    /// undone by a power loss. What an app keeps as its protected highest
    /// anchor is [`Device::durable_anchor`].
    #[must_use]
    pub fn high_anchor(&self) -> Option<(u64, Hash)> {
        self.high
    }

    /// The highest anchor this process confirmed durable: the `pack-state`
    /// of an update whose directory sync held, or the one
    /// [`Device::confirm_durable`] synced under the update lock. `None` after
    /// a boot until one of them, and always `None` on a directory that cannot
    /// sync ([`Durable::syncs_dir`]): an anchor no sync confirmed is never
    /// handed out as one an app may keep.
    #[must_use]
    pub fn durable_anchor(&self) -> Option<(u64, Hash)> {
        self.durable_high
    }

    /// The release `(seq, seal_id)` at the head of the path of the same
    /// confirmed `pack-state` as [`Device::durable_anchor`], under the same
    /// rules, and never below [`DeviceConfig::release_floor`] unless that
    /// state's trust file voided the kept release. An app keeps it with that anchor and boots with both
    /// ([`DeviceConfig::release_floor`]): the anchor alone cannot tell two
    /// releases under one anchor apart, so a `pack-state` written back from
    /// an older release would otherwise be served.
    #[must_use]
    pub fn durable_release(&self) -> Option<(u64, Hash)> {
        self.durable_release
    }

    /// The handle a call holds.
    #[must_use]
    pub fn hold(&self) -> Arc<Hold> {
        Arc::clone(&self.hold)
    }

    /// Whether the built-in pack is withdrawn.
    #[must_use]
    pub fn service(&self) -> Service {
        self.service
    }

    /// `true` after a bad pack-state file was ignored, or a reread after
    /// rename failed; also when `pack-state` did not read, or is missing or
    /// behind [`DeviceConfig::release_floor`].
    #[must_use]
    pub fn resume_blocked(&self) -> bool {
        self.blocked
    }

    /// Slots whose pack file failed the whole-body check at the last read of
    /// `pack-state`: the hash of the body, the trailer Release, the length,
    /// or the file itself. The device does not serve them.
    #[must_use]
    pub fn damaged_slots(&self) -> &[Slot] {
        &self.damaged
    }

    /// `true` when a stored file or `pack-state` could not be trusted and the
    /// network candidate has to be fetched and verified in full again.
    #[must_use]
    pub fn needs_refetch(&self) -> bool {
        self.blocked || !self.damaged.is_empty()
    }

    /// Release seals currently stored, built-in first.
    #[must_use]
    pub fn path(&self) -> &[Seal] {
        &self.path
    }

    raw_pub! {
    /// Checks `act` against the anchors this process has. Does not write.
    /// Public with `raw` only.
    ///
    /// # Errors
    ///
    /// The first fault of the pack or of its trust bundle.
    pub fn stage(&self, act: Activation) -> Result<Plan, StateFault> {
        let base = self.memory_base();
        let _ = decide(&self.cfg, self.anchor_floor, &base, act.trust(), Some(&act), None)?;
        let staged = open_head(&self.cfg, self.anchor_floor, act.trust())?;
        Ok(Plan { activation: act, staged_anchor: staged, verify: None })
    }
    }

    raw_pub! {
    /// The production install entry: bytes in, nothing the caller
    /// concluded. The engine itself judges the trust file against the device
    /// path and floors, admits the pack ([`adopt`]), fills the admission from
    /// the formal sections and verifies it ([`verify_formal`]: the slice
    /// rebuilt from `RECS` and `PROOF` against the trusted profile, the
    /// delivered rows, the required list, the self-test), and only then
    /// stages it. Inside the update lock the pack is admitted and verified
    /// again against the committed state before `CURRENT` moves. An
    /// [`Activation`], a [`Verified`], or an [`Admission`](crate::frozen::verified::Admission)
    /// is not accepted here; [`Device::install`] and [`Device::commit`] take a
    /// pack nothing verified in full and are raw, test-side steps.
    ///
    /// `inputs` are what the app compiled in: the trusted release profile and
    /// the required list. The built-in seal and the genesis anchor are the
    /// device's own configuration.
    ///
    /// # Errors
    ///
    /// [`StateFault::Verify`] when the full verification refuses the pack;
    /// otherwise as [`Device::stage`] and [`Device::commit`]. On a caller's
    /// directory: public with `raw` only; the production form is
    /// `frozen::install::DeviceDir::install_bytes` (feature `install`).
    pub fn install_bytes(&mut self, dir: &mut impl Durable, pack: Vec<u8>, trust: Vec<u8>, inputs: &TrustedInputs) -> Result<Service, StateFault> {
        let (act, _verified) = self.vet(pack, trust, inputs)?;
        let base = self.memory_base();
        let _ = decide(&self.cfg, self.anchor_floor, &base, act.trust(), Some(&act), Some(inputs))?;
        let staged = open_head(&self.cfg, self.anchor_floor, act.trust())?;
        let plan = Plan { activation: act, staged_anchor: staged, verify: Some(inputs.clone()) };
        self.commit(dir, plan)
    }
    }

    /// The full verification of a candidate against this device, without any
    /// write: the half of [`Device::install_bytes`] that a signing process
    /// runs on a sealed pack and the trust file it is about to issue.
    ///
    /// # Errors
    ///
    /// As [`Device::install_bytes`], before the lock.
    pub fn verify_candidate(&self, pack: Vec<u8>, trust: Vec<u8>, inputs: &TrustedInputs) -> Result<Verified, StateFault> {
        self.vet(pack, trust, inputs).map(|(_, verified)| verified)
    }

    fn vet(&self, pack: Vec<u8>, trust: Vec<u8>, inputs: &TrustedInputs) -> Result<(Activation, Verified), StateFault> {
        let base = self.memory_base();
        let (judgment, _) = judge_base(&self.cfg, self.anchor_floor, &base, &trust)?;
        // The floor of the new pack is the path the trust file keeps (as
        // under the lock, `decide`): after a revocation that is the tail of
        // `last_good`, not the voided tail.
        let kept = judgment.kept();
        if kept == 0 {
            return Err(StateFault::Release("release-start-voided"));
        }
        let after = base.path.get(..kept).and_then(<[Seal]>::last).ok_or(StateFault::Discontinuous)?.seq;
        let act = Activation::open(&judgment, &base.path, pack, trust, after)?;
        let verified = verify_formal(act.bytes(), inputs, &act.adopted()).map_err(verify_fault)?;
        Ok((act, verified))
    }

    raw_pub! {
    /// Commits `plan`. Takes the update lock, then re-reads [`STATE_NAME`]
    /// and admits the pack again against it. Public with `raw` only.
    ///
    /// A same-name file is left in place only when it is the very bytes just
    /// admitted and it verifies. The state commit still runs. A same-name
    /// file that differs is replaced only after `pack-state` no longer names it.
    ///
    /// # Errors
    ///
    /// [`StateFault::Locked`], a refused bundle, a bad frame, or an injected cut.
    pub fn commit(&mut self, dir: &mut impl Durable, plan: Plan) -> Result<Service, StateFault> {
        dir.lock()?;
        let out = self.commit_locked(dir, plan);
        dir.unlock();
        out
    }
    }

    fn commit_locked(&mut self, dir: &mut impl Durable, plan: Plan) -> Result<Service, StateFault> {
        let base = self.base_from_disk(dir)?;
        self.absorb_floor(&base);
        let ahead = base.high.is_some_and(|high| {
            high.0 > plan.staged_anchor.0 || (high.0 == plan.staged_anchor.0 && high.1 != plan.staged_anchor.1)
        });
        let trust = if ahead { base.trust.as_slice() } else { plan.activation.trust() };
        let accepted = decide(&self.cfg, self.anchor_floor, &base, trust, Some(&plan.activation), plan.verify.as_ref())?;
        if accepted.current.as_ref().is_some_and(|id| id.seal_id == plan.activation.adopted().seal_id) {
            let id = accepted.current.clone().ok_or(StateFault::PackSlot)?;
            let seal = seal_on(&accepted.path, &id)?.clone();
            self.place_pack(dir, &base, plan.activation.bytes(), &id, &seal)?;
        }
        self.persist(dir, &accepted)?;
        self.sweep(dir);
        Ok(self.service)
    }

    raw_pub! {
    /// Stages and commits. An existing pack file does not skip the commit.
    /// Public with `raw` only.
    ///
    /// # Errors
    ///
    /// As [`Device::stage`] and [`Device::commit`].
    pub fn install(&mut self, dir: &mut impl Durable, act: Activation) -> Result<Service, StateFault> {
        let plan = self.stage(act)?;
        self.commit(dir, plan)
    }
    }

    raw_pub! {
    /// A trust file only. Does not append a release seal and does not move
    /// `seq` forward. On a caller's directory: public with `raw` only
    /// (`frozen::install::DeviceDir::apply_notice` otherwise).
    ///
    /// # Errors
    ///
    /// [`StateFault::Locked`], a refused bundle, or an injected cut.
    pub fn apply_notice(&mut self, dir: &mut impl Durable, trust: Vec<u8>) -> Result<Service, StateFault> {
        dir.lock()?;
        let out = self.notice_locked(dir, trust);
        dir.unlock();
        out
    }
    }

    raw_pub! {
    /// Confirms under the update lock that the `pack-state` on disk is
    /// durable: syncs the directory, then reads the file again and serves
    /// it, and only then records its anchor as [`Device::durable_anchor`].
    /// Run it after a boot (a file a restart reads may still be a rename no
    /// sync confirmed) or after an update whose directory sync failed.
    /// `Ok(None)` when there is no `pack-state` or the directory cannot sync;
    /// on any error the durable anchor is left as it was. On a caller's
    /// directory: public with `raw` only
    /// (`frozen::install::DeviceDir::confirm_durable` otherwise).
    ///
    /// # Errors
    ///
    /// [`StateFault::Locked`], a failed directory sync, or a `pack-state`
    /// that does not verify.
    pub fn confirm_durable(&mut self, dir: &mut impl Durable) -> Result<Option<(u64, Hash)>, StateFault> {
        dir.lock()?;
        let out = self.confirm_locked(dir);
        dir.unlock();
        out
    }
    }

    fn confirm_locked(&mut self, dir: &mut impl Durable) -> Result<Option<(u64, Hash)>, StateFault> {
        if !dir.syncs_dir() {
            self.durable_high = None;
            self.durable_release = None;
            return Ok(None);
        }
        dir.sync_dir()?;
        if dir.read(STATE_NAME).is_none() {
            self.durable_high = None;
            self.durable_release = None;
            return Ok(None);
        }
        self.reread(dir)?;
        self.mark_durable();
        Ok(self.durable_high)
    }

    fn notice_locked(&mut self, dir: &mut impl Durable, trust: Vec<u8>) -> Result<Service, StateFault> {
        let base = self.base_from_disk(dir)?;
        let before = base.path.last().map(|seal| seal.seq);
        self.absorb_floor(&base);
        let accepted = decide(&self.cfg, self.anchor_floor, &base, &trust, None, None)?;
        if let Some(seq) = before {
            let after = accepted.path.last().map(|seal| seal.seq).unwrap_or(0);
            if after > seq {
                return Err(StateFault::Release("release-seq"));
            }
        }
        self.persist(dir, &accepted)?;
        self.sweep(dir);
        Ok(self.service)
    }

    fn fresh(cfg: DeviceConfig) -> Device {
        let path = vec![cfg.builtin.clone()];
        Device {
            anchor_floor: cfg.anchor_floor,
            cfg,
            hold: Arc::new(Hold { kind: HoldKind::Builtin, generation: 0 }),
            generation: 1,
            service: Service::Serving,
            path,
            trust: Vec::new(),
            current: None,
            backup: None,
            high: None,
            durable_high: None,
            durable_release: None,
            floor_voided: false,
            blocked: false,
            damaged: Vec::new(),
        }
    }

    /// Records the served `pack-state` as confirmed durable. The release
    /// handed out is its path head, but never below the release the app
    /// kept ([`DeviceConfig::release_floor`]) unless the state's trust file
    /// voided that release.
    fn mark_durable(&mut self) {
        self.durable_high = self.high;
        let head = self.path.last().and_then(|seal| Some((seal.seq, seal.id().ok()?)));
        let kept = self.cfg.release_floor.filter(|floor| !self.floor_voided && !holds_release(&self.path, *floor));
        self.durable_release = self.high.and(kept.or(head));
    }

    /// After a commit that held: deletes the pack files the committed state
    /// no longer names (an older pack, a withdrawn or voided one) and any
    /// partial write. Runs under the update lock, so no other process is
    /// writing one. A file that does not go stays for the next commit.
    fn sweep(&self, dir: &mut impl Durable) {
        let keep: Vec<String> = [&self.current, &self.backup].into_iter().flatten().map(PackId::file_name).collect();
        for name in dir.list() {
            let partial = name.strip_suffix(".part").is_some_and(is_pack_name);
            if partial || (is_pack_name(&name) && !keep.contains(&name)) {
                let _ = dir.delete(&name);
            }
        }
    }

    fn memory_base(&self) -> Base {
        Base {
            high: self.high,
            path: self.path.clone(),
            current: self.current.clone(),
            backup: self.backup.clone(),
            trust: self.trust.clone(),
        }
    }

    fn base_from_disk(&self, dir: &impl Durable) -> Result<Base, StateFault> {
        match dir.read(STATE_NAME) {
            None => Ok(self.memory_base()),
            Some(bytes) => match accept_stored(&self.cfg, self.anchor_floor, &bytes) {
                Ok(accepted) => Ok(Base {
                    high: Some(accepted.high),
                    path: accepted.path,
                    current: accepted.current,
                    backup: accepted.backup,
                    trust: accepted.trust,
                }),
                Err(_) => Ok(self.memory_base()),
            },
        }
    }

    /// A disk high that is strictly newer becomes the memory floor. A fork at the same seq does not.
    fn absorb_floor(&mut self, base: &Base) {
        let Some(disk) = base.high else {
            return;
        };
        let raise = self.anchor_floor.map(|caller| disk.0 > caller.0).unwrap_or(true);
        if raise && !below(disk, self.anchor_floor) {
            self.anchor_floor = Some(disk);
        }
    }

    fn place_pack(
        &mut self,
        dir: &mut impl Durable,
        base: &Base,
        bytes: &[u8],
        id: &PackId,
        seal: &Seal,
    ) -> Result<(), StateFault> {
        let name = id.file_name();
        if let Some(existing) = dir.read(&name) {
            // Reuse only the very bytes just verified under the lock: a file
            // that differs anywhere (its Snapshot, say) is another file.
            if existing.as_slice() == bytes && file_matches(&existing, id, seal) {
                return Ok(());
            }
            if slot_uses(&base.current, &name) || slot_uses(&base.backup, &name) {
                let cleared = clear_slot(base, &name)?;
                self.persist(dir, &cleared)?;
            }
        }
        if bytes.len() as u64 != id.byte_len {
            return Err(StateFault::Identity);
        }
        dir.write_sync(&name, bytes, Cut::PackSync)?;
        Ok(())
    }

    fn persist(&mut self, dir: &mut impl Durable, accepted: &Accepted) -> Result<(), StateFault> {
        let bytes = encode(&accepted.to_state())?;
        dir.write_sync(STATE_TEMP, &bytes, Cut::StateTempSync)?;
        dir.rename(STATE_TEMP, STATE_NAME)?;
        let synced = dir.sync_dir();
        let pointer = synced.is_ok() && dir.consume_cut(Cut::PointerSwap);
        let reread = self.reread(dir);
        if reread.is_err() {
            self.serve_builtin();
        }
        // A rename whose directory sync failed moves what is served (a
        // restart reads it now), never the durable anchor.
        if synced.is_ok() && reread.is_ok() && dir.syncs_dir() {
            self.mark_durable();
        }
        synced?;
        if pointer {
            return Err(StateFault::Injected(Cut::PointerSwap));
        }
        reread
    }

    fn reread(&mut self, dir: &impl Durable) -> Result<(), StateFault> {
        let bytes = dir.read(STATE_NAME).ok_or(StateFault::Missing)?;
        let accepted = accept_stored(&self.cfg, self.anchor_floor, &bytes)?;
        let served = serve_stored(dir, &self.cfg, self.anchor_floor, &accepted);
        self.install_memory(&accepted, served);
        Ok(())
    }

    fn serve_builtin(&mut self) {
        self.current = None;
        self.backup = None;
        self.service = Service::Serving;
        self.blocked = true;
        self.damaged.clear();
        self.hold = Arc::new(Hold { kind: HoldKind::Builtin, generation: self.generation });
        self.generation += 1;
    }

    fn install_memory(&mut self, accepted: &Accepted, served: Served) {
        if !below(accepted.high, self.anchor_floor) {
            self.anchor_floor = Some(accepted.high);
        }
        self.high = Some(accepted.high);
        self.trust = accepted.trust.clone();
        self.path = accepted.path.clone();
        self.current = accepted.current.clone();
        self.backup = accepted.backup.clone();
        self.service = served.service;
        self.floor_voided = accepted.floor_voided;
        self.blocked = false;
        self.damaged = served.damaged;
        let kind = match served.id {
            Some(id) => HoldKind::Pack(id),
            None => HoldKind::Builtin,
        };
        self.hold = Arc::new(Hold { kind, generation: self.generation });
        self.generation += 1;
    }
}

fn clear_slot(base: &Base, name: &str) -> Result<Accepted, StateFault> {
    let high = base.high.ok_or(StateFault::Missing)?;
    let current = base.current.clone().filter(|id| id.file_name() != name);
    let backup = base.backup.clone().filter(|id| id.file_name() != name);
    Ok(Accepted {
        high,
        trust: base.trust.clone(),
        path: base.path.clone(),
        service: Service::Serving,
        current,
        backup,
        // Only written, then read back and judged again.
        floor_voided: false,
    })
}

/// A pack file name: `<pack_hash hex>-<seal_id hex>`.
fn is_pack_name(name: &str) -> bool {
    let raw = name.as_bytes();
    raw.len() == 129
        && raw.iter().enumerate().all(|(at, byte)| if at == 64 { *byte == b'-' } else { matches!(byte, b'0'..=b'9' | b'a'..=b'f') })
}

/// The app holds a release past the built-in one.
fn past_builtin(cfg: &DeviceConfig) -> bool {
    cfg.release_floor.is_some_and(|(seq, id)| seq != cfg.builtin.seq || cfg.builtin.id().ok() != Some(id))
}

/// `path` holds the release `(seq, seal_id)`.
fn holds_release(path: &[Seal], (seq, id): (u64, Hash)) -> bool {
    path.iter().any(|seal| seal.seq == seq && seal.id().ok() == Some(id))
}

/// `path` lacks the release the app holds and `bundle` does not void it:
/// an older state written back, or a pack from before it. A trust file is
/// anchors plus seals anyone may pair, so a newer anchor alone voids
/// nothing. Under the anchor the app pinned nothing new can void it. A
/// newer anchor voids it only when it withdraws it; when it voids it on the
/// device's own stored path (the `kept` prefix of `stored` ends before it);
/// when every key that was a release key up to the pinned anchor (one of
/// them signed it) is revoked with no cut or a cut below its `seq`; or when
/// the file's release chain holds another seal at its `seq` above a cut.
/// The same chain, a chain that does not reach it, or a fork with no cut
/// below it binds.
fn behind_release_floor(cfg: &DeviceConfig, bundle: &VerifiedBundle, stored: &[Seal], kept: usize, path: &[Seal]) -> bool {
    let Some((seq, id)) = cfg.release_floor else {
        return false;
    };
    let is_floor = |seal: &Seal| seal.seq == seq && seal.id().ok() == Some(id);
    if holds_release(path, (seq, id)) {
        return false;
    }
    let pinned = cfg.anchor_floor.unwrap_or((0, cfg.genesis));
    if bundle.anchor_head() == pinned {
        return true;
    }
    let view = bundle.view();
    if view.is_withdrawn(seq, &id) || stored.iter().position(is_floor).is_some_and(|at| at >= kept) {
        return false;
    }
    let known: Vec<&PublicKey> = usize::try_from(pinned.0)
        .ok()
        .and_then(|n| bundle.chain().statements().get(..=n))
        .unwrap_or_default()
        .iter()
        .flat_map(|s| s.release_keys.iter().chain(s.revoked.iter().filter(|r| r.role == Role::Release).map(|r| &r.key)))
        .collect();
    let signer_cut = |key: &&PublicKey| view.revocation(key).is_some_and(|r| r.cut.is_none_or(|(cut, _)| cut < seq));
    if !known.is_empty() && known.iter().all(signer_cut) {
        return false;
    }
    let on_chain = usize::try_from(seq).ok().and_then(|s| s.checked_sub(1)).and_then(|at| bundle.seals().get(at));
    match on_chain {
        Some(seal) if seal.id().ok() != Some(id) => !view.cuts().any(|(cut, _)| cut < seq),
        _ => true,
    }
}

fn slot_uses(slot: &Option<PackId>, name: &str) -> bool {
    slot.as_ref().is_some_and(|id| id.file_name() == name)
}

fn below(high: (u64, Hash), floor: Option<(u64, Hash)>) -> bool {
    match floor {
        None => false,
        Some(floor) => high.0 < floor.0 || (high.0 == floor.0 && high.1 != floor.1),
    }
}

/// The newer of the caller floor and a disk high that extends it.
fn newer_anchor(caller: Option<(u64, Hash)>, disk: Option<(u64, Hash)>) -> Result<Option<(u64, Hash)>, StateFault> {
    match (caller, disk) {
        (None, disk) => Ok(disk),
        (Some(caller), None) => Ok(Some(caller)),
        (Some(caller), Some(disk)) if disk.0 == caller.0 && disk.1 != caller.1 => Err(StateFault::AnchorFloor),
        (Some(_caller), Some(disk)) if disk.0 > _caller.0 => Ok(Some(disk)),
        (Some(caller), Some(_)) => Ok(Some(caller)),
    }
}

fn open_head(cfg: &DeviceConfig, floor: Option<(u64, Hash)>, trust: &[u8]) -> Result<(u64, Hash), StateFault> {
    let bundle = open_trust_bundle(trust, &cfg.genesis, &TrustFloor { anchor: floor, release: None }).map_err(trust_err)?;
    let head = bundle.anchor_head();
    if below(head, floor) {
        return Err(StateFault::AnchorFloor);
    }
    Ok(head)
}

fn trust_err(err: crate::evidence::trust_bundle::BundleError) -> StateFault {
    StateFault::Trust(err.fault.code())
}

fn map_trust(err: TrustFault) -> StateFault {
    match err {
        TrustFault::Bundle(err) => StateFault::Trust(err.fault.code()),
        TrustFault::Release(err) => StateFault::Release(err.fault.code()),
        TrustFault::Pack("pack-not-builtin" | "pack-path-empty") => StateFault::BuiltinMismatch,
        TrustFault::Pack("pack-path-signature") => StateFault::BadSignature,
        TrustFault::Pack("pack-cut") => StateFault::Discontinuous,
        TrustFault::Pack("pack-frame" | "pack-tail-bytes" | "pack-tail-id") => StateFault::Identity,
        TrustFault::Pack(code @ ("release-withdrawn" | "release-behind" | "release-endpoint-key")) => StateFault::Release(code),
        TrustFault::Pack(code) => StateFault::Pack(code),
    }
}

/// What [`retreat_floor`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retreat {
    /// How many seals of the stored path stay. The rest were voided.
    pub kept: usize,
    /// Floor the activating verify used. Its anchor half is the caller's.
    pub verify_floor: TrustFloor,
    /// Floor to store: the verified file's own highest anchor and release head.
    pub committed_floor: TrustFloor,
}

/// The shared floor retreat, with no I/O and no change to any state.
///
/// The new anchor chain is verified under the caller's anchor floor first and
/// the file is judged against `path`, the full stored release path with the
/// built-in seal first. Only [`Position::Voided`] moves the release half of
/// the floor, to exactly its `last_good`, or clears it when that is `None`.
/// [`Position::Valid`], a release mismatch, a release behind the floor, or a
/// `last_good` the file names itself never move it, and the anchor floor is
/// never lowered. The whole file is then verified again under the decided
/// floor. The first verify is not an activation. Two chain verifications and
/// the path's signature checks are the cost.
///
/// # Errors
///
/// A refused bundle or path, [`StateFault::BuiltinMismatch`] when the first
/// seal is not `builtin_seal_id`, or [`StateFault::AnchorFloor`].
pub fn retreat_floor(
    trust: &[u8],
    genesis: &Hash,
    builtin_seal_id: &Hash,
    path: &[Seal],
    floor: &TrustFloor,
) -> Result<Retreat, StateFault> {
    let judged = judge(trust, genesis, &trust::Device { builtin_seal_id, path, floor, backup: None }).map_err(map_trust)?;
    let kept = judged.kept();
    let release = if kept == 0 {
        None
    } else if kept >= path.len() {
        floor.release
    } else {
        let last = path.get(kept - 1).ok_or(StateFault::Discontinuous)?;
        Some((last.seq, last.id().map_err(|_| StateFault::Seal)?))
    };
    let verify_floor = TrustFloor { anchor: floor.anchor, release };
    let bundle = open_trust_bundle(trust, genesis, &verify_floor).map_err(trust_err)?;
    if below(bundle.anchor_head(), floor.anchor) {
        return Err(StateFault::AnchorFloor);
    }
    Ok(Retreat { kept, verify_floor, committed_floor: bundle.floor() })
}

/// VPK 1.1 frame: body hash, trailer Release bytes, `seq`, and `seal_id`.
fn bind_frame(pack: &[u8], adopted: &Adopted, judgment: &Judgment) -> Result<(), StateFault> {
    let seal = judgment
        .seals()
        .iter()
        .find(|seal| seal.seq == adopted.seq && seal.id().ok() == Some(adopted.seal_id))
        .ok_or(StateFault::Identity)?;
    let id = PackId {
        pack_hash: adopted.pack_hash,
        byte_len: u64::try_from(pack.len()).unwrap_or(u64::MAX),
        seq: adopted.seq,
        seal_id: adopted.seal_id,
    };
    if file_matches(pack, &id, seal) {
        Ok(())
    } else {
        Err(StateFault::Identity)
    }
}

/// Formal frame plus the release trailer bound to `seal`, and the file length.
fn file_matches(bytes: &[u8], id: &PackId, seal: &Seal) -> bool {
    if bytes.len() as u64 != id.byte_len {
        return false;
    }
    let Ok(opened) = crate::frozen::pack::Candidate::open(bytes) else {
        return false;
    };
    if opened.pack_hash() != id.pack_hash || opened.pack_hash() != seal.root {
        return false;
    }
    let Ok(raw) = seal_bytes(seal) else {
        return false;
    };
    if opened.release_seal() != raw.as_slice() {
        return false;
    }
    let Ok(release) = seal_from_bytes(opened.release_seal()) else {
        return false;
    };
    let Ok(seal_id) = release.id() else {
        return false;
    };
    release.seq == id.seq && seal_id == id.seal_id && release.root == opened.pack_hash()
}

fn verify_fault(err: crate::error::Error) -> StateFault {
    use crate::error::Error;
    StateFault::Verify(match err {
        Error::Tampered { what } | Error::Corrupt { what, .. } => what,
        Error::Invalid { .. } => "verify-invalid",
        Error::Limit { what, .. } => what,
        _ => "verify",
    })
}

/// The trust file judged against the device path and floors: the judgment
/// and the anchor pin it used.
fn judge_base(
    cfg: &DeviceConfig,
    floor: Option<(u64, Hash)>,
    base: &Base,
    trust: &[u8],
) -> Result<(Judgment, Option<(u64, Hash)>), StateFault> {
    let pin = newer_anchor(floor, base.high)?;
    let builtin_id = cfg.builtin.id().map_err(|_| StateFault::Seal)?;
    let release_pin = match base.path.last() {
        Some(seal) => Some((seal.seq, seal.id().map_err(|_| StateFault::Seal)?)),
        None => None,
    };
    let trust_floor = TrustFloor { anchor: pin, release: release_pin };
    let backup = base.backup.as_ref().map(|id| (id.seq, id.seal_id));
    let judgment = judge(
        trust,
        &cfg.genesis,
        &trust::Device {
            builtin_seal_id: &builtin_id,
            path: &base.path,
            floor: &trust_floor,
            backup,
        },
    )
    .map_err(map_trust)?;
    Ok((judgment, pin))
}

fn decide(
    cfg: &DeviceConfig,
    floor: Option<(u64, Hash)>,
    base: &Base,
    trust: &[u8],
    act: Option<&Activation>,
    verify: Option<&TrustedInputs>,
) -> Result<Accepted, StateFault> {
    let (judgment, pin) = judge_base(cfg, floor, base, trust)?;
    let bundle = open_trust_bundle(trust, &cfg.genesis, &TrustFloor { anchor: pin, release: None }).map_err(trust_err)?;
    let head = bundle.anchor_head();
    if below(head, pin) {
        return Err(StateFault::AnchorFloor);
    }
    let kept = judgment.kept();
    let mut path = if kept == 0 {
        vec![cfg.builtin.clone()]
    } else {
        base.path.get(..kept).ok_or(StateFault::Discontinuous)?.to_vec()
    };
    let mut adopted_id = None;
    if let Some(act) = act {
        if kept == 0 {
            return Err(StateFault::Release("release-start-voided"));
        }
        let after = path.last().ok_or(StateFault::PathCount)?.seq;
        let adopted = adopt(&judgment, &base.path, act.bytes(), after).map_err(map_trust)?;
        if adopted.seq != act.adopted().seq || adopted.seal_id != act.adopted().seal_id || adopted.pack_hash != act.adopted().pack_hash {
            return Err(StateFault::Identity);
        }
        bind_frame(act.bytes(), &adopted, &judgment)?;
        if let Some(inputs) = verify {
            verify_formal(act.bytes(), inputs, &adopted).map_err(verify_fault)?;
        }
        let append: Vec<Seal> = judgment.seals().iter().filter(|seal| seal.seq > after && seal.seq <= adopted.seq).cloned().collect();
        path.extend(append);
        adopted_id = Some(PackId {
            pack_hash: adopted.pack_hash,
            byte_len: u64::try_from(act.bytes().len()).unwrap_or(u64::MAX),
            seq: adopted.seq,
            seal_id: adopted.seal_id,
        });
    }
    if behind_release_floor(cfg, &bundle, &base.path, kept, &path) {
        return Err(StateFault::Release("release-floor"));
    }
    let floor_voided = cfg.release_floor.is_some_and(|floor| !holds_release(&path, floor));
    let (current, backup) = slots(base, &path, adopted_id)?;
    let view = bundle.view();
    let position = if kept == 0 {
        Position::Voided { last_good: None }
    } else {
        position_status(&view, &path).map_err(|err| StateFault::Release(err.fault.code()))?
    };
    let (_, service) = select(&view, &path, position, &current, &backup, &mut |_, _| true)?;
    Ok(Accepted {
        high: head,
        trust: trust.to_vec(),
        path,
        current,
        backup,
        service,
        floor_voided,
    })
}

fn seal_on<'a>(path: &'a [Seal], id: &PackId) -> Result<&'a Seal, StateFault> {
    path.iter()
        .find(|seal| seal.seq == id.seq && seal.id().ok() == Some(id.seal_id) && seal.root == id.pack_hash)
        .ok_or(StateFault::PackSlot)
}

fn slots(base: &Base, path: &[Seal], new_pack: Option<PackId>) -> Result<(Option<PackId>, Option<PackId>), StateFault> {
    let on = |id: &PackId| seal_on(path, id).is_ok();
    if let Some(id) = new_pack {
        let backup = base.current.clone().filter(|old| on(old) && old.seal_id != id.seal_id);
        return Ok((Some(id), backup));
    }
    Ok((base.current.clone().filter(on), base.backup.clone().filter(on)))
}

/// Picks what to serve. `files` is asked about a slot only when the anchor
/// view and the path already allow it, current before backup, and a backup
/// whose current is served is never asked about.
fn select(
    view: &AnchorView,
    path: &[Seal],
    position: Position,
    current: &Option<PackId>,
    backup: &Option<PackId>,
    files: &mut dyn FnMut(&PackId, Slot) -> bool,
) -> Result<(Option<PackId>, Service), StateFault> {
    let prefix_end = match position {
        Position::Valid => path.len(),
        Position::Voided { last_good: Some((seq, _)) } => path.iter().position(|seal| seal.seq == seq).map_or(0, |n| n + 1),
        Position::Voided { last_good: None } => 0,
    };
    let prefix = &path[..prefix_end];
    if let Some(id) = current.clone().filter(|id| usable(view, prefix, id) && files(id, Slot::Current)) {
        return Ok((Some(id), Service::Serving));
    }
    if let Some(id) = backup.clone().filter(|id| usable(view, prefix, id) && files(id, Slot::Backup)) {
        return Ok((Some(id), Service::Serving));
    }
    let builtin_bad = path.first().is_none_or(|seal| {
        let id = seal.id().ok();
        prefix_end == 0 || id.is_some_and(|id| view.is_withdrawn(seal.seq, &id))
    });
    if builtin_bad {
        Ok((None, Service::BuiltinWithdrawn))
    } else {
        Ok((None, Service::Serving))
    }
}

fn usable(view: &AnchorView, prefix: &[Seal], id: &PackId) -> bool {
    let on = prefix.iter().any(|seal| seal.seq == id.seq && seal.id().ok() == Some(id.seal_id));
    on && !view.is_withdrawn(id.seq, &id.seal_id)
}

fn accept_stored(cfg: &DeviceConfig, floor: Option<(u64, Hash)>, bytes: &[u8]) -> Result<Accepted, StateFault> {
    let state = decode(bytes)?;
    let base = Base {
        high: None,
        path: state.path,
        current: state.current,
        backup: state.backup,
        trust: Vec::new(),
    };
    let accepted = decide(cfg, floor, &base, &state.trust, None, None)?;
    if accepted.high != state.high_anchor || below(state.high_anchor, floor) {
        return Err(StateFault::AnchorFloor);
    }
    Ok(accepted)
}

fn file_ok(dir: &impl Durable, id: &PackId, seal: &Seal) -> bool {
    match dir.read(&id.file_name()) {
        Some(bytes) => file_matches(&bytes, id, seal),
        None => false,
    }
}

fn serve_stored(dir: &impl Durable, cfg: &DeviceConfig, floor: Option<(u64, Hash)>, accepted: &Accepted) -> Served {
    if accepted.service == Service::BuiltinWithdrawn {
        return Served { id: None, service: Service::BuiltinWithdrawn, damaged: Vec::new() };
    }
    let Ok(bundle) = open_trust_bundle(&accepted.trust, &cfg.genesis, &TrustFloor { anchor: floor, release: None }) else {
        return Served { id: None, service: Service::Serving, damaged: Vec::new() };
    };
    let view = bundle.view();
    let position = position_status(&view, &accepted.path).unwrap_or(Position::Valid);
    let mut damaged = Vec::new();
    let mut check = |id: &PackId, slot: Slot| {
        let ok = seal_on(&accepted.path, id).is_ok_and(|seal| file_ok(dir, id, seal));
        if !ok {
            damaged.push(slot);
        }
        ok
    };
    let (id, service) = select(&view, &accepted.path, position, &accepted.current, &accepted.backup, &mut check)
        .unwrap_or((None, Service::Serving));
    Served { id, service, damaged }
}

/// Writes `VPS1`. `present = 0` stores 81 zero bytes after the flag.
///
/// # Errors
///
/// [`StateFault::Seal`] or [`StateFault::PathCount`].
pub fn encode(state: &PackState) -> Result<Vec<u8>, StateFault> {
    if state.path.is_empty() || state.path.len() > 4096 {
        return Err(StateFault::PathCount);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&VPS1_MAGIC);
    out.extend_from_slice(&VPS1_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&state.high_anchor.0.to_le_bytes());
    out.extend_from_slice(&state.high_anchor.1.0);
    let trust_len = u32::try_from(state.trust.len()).map_err(|_| StateFault::Truncated)?;
    if state.trust.len() > MAX_TRUST_BUNDLE_LEN {
        return Err(StateFault::Trust(BundleFault::TooLarge.code()));
    }
    out.extend_from_slice(&trust_len.to_le_bytes());
    out.extend_from_slice(&state.trust);
    let count = u32::try_from(state.path.len()).map_err(|_| StateFault::PathCount)?;
    out.extend_from_slice(&count.to_le_bytes());
    for seal in &state.path {
        let raw = seal_bytes(seal).map_err(|_| StateFault::Seal)?;
        if raw.len() > MAX_SEAL_LEN {
            return Err(StateFault::Seal);
        }
        let n = u32::try_from(raw.len()).map_err(|_| StateFault::Seal)?;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&raw);
    }
    write_slot(&mut out, &state.current);
    write_slot(&mut out, &state.backup);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn write_slot(out: &mut Vec<u8>, slot: &Option<PackId>) {
    match slot {
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 80]);
        }
        Some(id) => {
            out.push(1);
            out.extend_from_slice(&id.pack_hash.0);
            out.extend_from_slice(&id.byte_len.to_le_bytes());
            out.extend_from_slice(&id.seq.to_le_bytes());
            out.extend_from_slice(&id.seal_id.0);
        }
    }
}

/// Reads `VPS1`. Does not check signatures.
///
/// # Errors
///
/// The first framing fault.
pub fn decode(bytes: &[u8]) -> Result<PackState, StateFault> {
    if bytes.len() < 8 {
        return Err(StateFault::Truncated);
    }
    let (body, crc_bytes) = bytes.split_at(bytes.len() - 4);
    let got = u32::from_le_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
    if crc32c(body) != got {
        return Err(StateFault::Crc);
    }
    let mut reader = Reader { bytes: body, pos: 0 };
    let magic = reader.take(4)?;
    if magic != VPS1_MAGIC {
        return Err(StateFault::Magic);
    }
    if reader.u16()? != VPS1_VERSION {
        return Err(StateFault::Version);
    }
    if reader.u16()? != 0 {
        return Err(StateFault::Reserved);
    }
    let seq = reader.u64()?;
    let anchor = Hash(reader.arr()?);
    let trust_len = reader.u32()? as usize;
    if trust_len > MAX_TRUST_BUNDLE_LEN {
        return Err(StateFault::Trust(BundleFault::TooLarge.code()));
    }
    let trust = reader.take(trust_len)?.to_vec();
    let count = reader.u32()? as usize;
    if count == 0 || count > 4096 {
        return Err(StateFault::PathCount);
    }
    let mut path = Vec::with_capacity(count);
    for _ in 0..count {
        let n = reader.u32()? as usize;
        if n > MAX_SEAL_LEN {
            return Err(StateFault::Seal);
        }
        let raw = reader.take(n)?;
        path.push(seal_from_bytes(raw).map_err(|_| StateFault::Seal)?);
    }
    let current = read_slot(&mut reader)?;
    let backup = read_slot(&mut reader)?;
    if reader.pos != body.len() {
        return Err(StateFault::Truncated);
    }
    Ok(PackState {
        high_anchor: (seq, anchor),
        trust,
        path,
        current,
        backup,
    })
}

fn read_slot(reader: &mut Reader<'_>) -> Result<Option<PackId>, StateFault> {
    let present = reader.take(1)?[0];
    let hash = Hash(reader.arr()?);
    let byte_len = reader.u64()?;
    let seq = reader.u64()?;
    let seal_id = Hash(reader.arr()?);
    match present {
        0 => {
            if hash != Hash::ZERO || byte_len != 0 || seq != 0 || seal_id != Hash::ZERO {
                return Err(StateFault::ZeroSlot);
            }
            Ok(None)
        }
        1 => {
            if hash == Hash::ZERO || seal_id == Hash::ZERO || byte_len == 0 || seq == 0 {
                return Err(StateFault::PackSlot);
            }
            Ok(Some(PackId { pack_hash: hash, byte_len, seq, seal_id }))
        }
        _ => Err(StateFault::Present),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], StateFault> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.bytes.len()).ok_or(StateFault::Truncated)?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, StateFault> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, StateFault> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, StateFault> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| StateFault::Truncated)?))
    }

    fn arr(&mut self) -> Result<[u8; 32], StateFault> {
        let bytes = self.take(32)?;
        bytes.try_into().map_err(|_| StateFault::Truncated)
    }
}
