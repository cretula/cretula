# Disk Encryption Deployment Guide

> **Draft — wording subject to maintainer approval**

Cretula does not encrypt its store files, index files, text dumps, inclusion proofs, frozen packs, or device pack-state files. Data written by Cretula is stored in plaintext on disk.

If your deployment must protect store data when a computer, mobile device, or storage medium is lost, stolen, or decommissioned, place the store directory on an encrypted volume or encrypted container managed by the operating system.

Operating-system encryption protects data while the volume or device is locked or powered off. It does not isolate data from processes running under the same user account after unlock, and it does not protect copies written to unencrypted backups, exports, Git repositories, or cloud-synced folders.

---

## 1. macOS

macOS supports full-volume encryption with FileVault and scoped per-store encryption with encrypted APFS disk images.

### Option A: FileVault (full volume)

**How to enable:**

- Open **System Settings -> Privacy & Security -> FileVault** and choose **Turn On**, or run:

  ```sh
  sudo fdesetup enable
  ```

- Record the recovery key in a separate, secure location outside the machine.

**How to verify:**

```sh
fdesetup status
diskutil apfs list
```

Confirm that `fdesetup status` reports `FileVault is On.` and that the target APFS volume shows `FileVault: Yes`.

### Option B: Encrypted APFS disk image (scoped container)

Use an encrypted disk image if you want the store to live in a separately mountable container with its own passphrase:

**How to enable:**

```sh
hdiutil create -type SPARSEBUNDLE -fs APFS -size 2g -encryption AES-256 \
  -volname cretula-store /path/to/cretula-store.sparsebundle
hdiutil attach /path/to/cretula-store.sparsebundle
mkdir -p -m 700 /Volumes/cretula-store/store
```

Place the Cretula store inside `/Volumes/cretula-store/store`. When the store is no longer in use, close the application and detach the volume:

```sh
hdiutil detach /Volumes/cretula-store
```

**How to verify:**

```sh
hdiutil isencrypted /path/to/cretula-store.sparsebundle
```

Run it while the image is detached (on an attached image it fails with "Resource temporarily unavailable") and confirm that it reports `encrypted: YES`. Do not judge the image by `diskutil info /Volumes/cretula-store`: the encryption is in the image file, below the volume, so `diskutil info` shows `Encrypted: No` and `FileVault: No` for a correctly encrypted image.

### Limitations (macOS)

- While the startup disk is unlocked or the encrypted disk image is mounted, any process running under the same user account (or `root`) can read the store files.
- Time Machine backups, iCloud Drive, third-party cloud-sync folders, Spotlight indexes, and exported dumps or packs are outside the local volume's protection boundary unless those destinations are independently encrypted. Do not place stores inside unencrypted cloud-sync directories.
- Detach encrypted disk images only after closing the store cleanly; forcing a detach while writes are in flight can leave an unclean volume state.

---

## 2. Linux

Linux deployments can place Cretula stores on a LUKS / `dm-crypt` block device (partition or loop-backed file container) or, where block-level encryption is not feasible, in an `fscrypt`-encrypted directory.

### Option A: LUKS / `dm-crypt` (partition or file container)

**How to enable (dedicated partition):**

Replace `/dev/sdXn` with the target unused partition (formatting erases existing data on that partition):

```sh
sudo cryptsetup luksFormat /dev/sdXn
sudo cryptsetup open /dev/sdXn cretula_data
sudo mkfs.ext4 /dev/mapper/cretula_data
sudo mkdir -p /mnt/cretula
sudo mount /dev/mapper/cretula_data /mnt/cretula
sudo install -d -o "$USER" -g "$USER" -m 700 /mnt/cretula/store
```

**How to enable (file container):**

If a dedicated partition is not available, create a file-backed LUKS container:

```sh
truncate -s 2G /path/to/cretula.img
sudo cryptsetup luksFormat /path/to/cretula.img
sudo cryptsetup open /path/to/cretula.img cretula_data
sudo mkfs.ext4 /dev/mapper/cretula_data
sudo mkdir -p /mnt/cretula
sudo mount /dev/mapper/cretula_data /mnt/cretula
sudo install -d -o "$USER" -g "$USER" -m 700 /mnt/cretula/store
```

When finished using a manual mount, close the application, unmount the filesystem, and close the mapping:

```sh
sudo umount /mnt/cretula
sudo cryptsetup close cretula_data
```

**How to verify:**

```sh
sudo cryptsetup status cretula_data
lsblk -f
findmnt -T /mnt/cretula/store
```

Confirm that `cryptsetup status` reports `/dev/mapper/cretula_data is active` with type `LUKS2` (or `LUKS1`), and that `findmnt -T` confirms the store path resolves to `/dev/mapper/cretula_data`.

### Option B: `fscrypt` (directory-level encryption)

`fscrypt` encrypts individual directories on supported filesystems (such as `ext4` created or tuned with the `encrypt` feature, `f2fs`, or `ubifs`) without creating a separate block device.

**How to enable:**

```sh
sudo fscrypt setup
mkdir -m 700 /path/to/store
fscrypt encrypt /path/to/store
```

Use `fscrypt unlock /path/to/store` and `fscrypt lock /path/to/store` to control access between sessions.

**How to verify:**

```sh
fscrypt status /path/to/store
```

Confirm that the output reports the directory is encrypted with `fscrypt` and shows its current `Unlocked` or `Locked` state.

### Limitations (Linux)

- Once a LUKS mapping or `fscrypt` directory is unlocked, processes running under the owning UID (or `root` / processes with `CAP_DAC_OVERRIDE`) can read the store files.
- With `fscrypt`, file sizes, timestamps, and directory metadata remain visible even while the directory is locked; LUKS hides filesystem metadata while closed.
- Unencrypted swap partitions, hibernation images, core dumps, system backups, remote sync tools, and exported dumps, proofs, or frozen packs stored outside the encrypted mount are not covered. Configure encrypted swap if sensitive records may be paged out.

---

## 3. Windows

Windows provides BitLocker Drive Encryption (Pro, Enterprise, and Education editions) and Device Encryption (supported Windows Home devices with TPM and Secure Boot).

**How to enable:**

- **BitLocker (GUI):** Open **Control Panel -> System and Security -> BitLocker Drive Encryption** (or **Settings -> Privacy & security -> Device encryption**) and turn on BitLocker for the drive holding the store. Store the recovery key outside the machine.
- **BitLocker (elevated PowerShell):**

  ```powershell
  Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -RecoveryPasswordProtector
  ```

- **Device Encryption (Windows Home):** Open **Settings -> Privacy & security -> Device encryption** and toggle **Device encryption** to **On**.

**How to verify:**

Run either command in an elevated terminal:

```cmd
manage-bde -status
```

```powershell
Get-BitLockerVolume | Format-Table MountPoint, VolumeStatus, EncryptionPercentage, ProtectionStatus
```

Confirm that the target drive reports `Conversion Status: Fully Encrypted`, `Percentage Encrypted: 100.0%`, and `Protection Status: Protection On` (or `FullyEncrypted`, `100`, `On` in PowerShell).

### Limitations (Windows)

- Once Windows boots and unlocks the volume (including automatic TPM-only unlock), processes running in the signed-in user's session or with Administrator / `SYSTEM` privileges can read files on the drive. Configuring a BitLocker pre-boot PIN or startup key reduces exposure if a powered-off or hibernating machine is stolen.
- Cloud-synced directories (such as OneDrive), external USB copies, backups written to unencrypted destinations, and exported dumps or packs are outside the local drive's BitLocker protection.
- POSIX permission modes (`0600` / `0700`) do not apply on Windows. Restrict access to the store folder with NTFS access control lists (ACLs), for example using `icacls`.

---

## 4. Android

Modern Android devices use File-Based Encryption (FBE) by default (required on devices launching with Android 10 and later).

**How to enable:**

- Configure a strong device lock screen credential (PIN, pattern, or password) so encryption keys are bound to user authentication.
- Store Cretula files inside the application's private credential-encrypted (CE) internal storage (`Context.getFilesDir()`), not on shared external storage, removable SD cards, or device-encrypted (DE) storage.

**How to verify:**

- On the device, open **Settings -> Security & privacy -> More security & privacy -> Encryption & credentials** (menu labels vary by manufacturer) and confirm it shows **Encrypted**.
- On a development device over `adb`:

  ```sh
  adb shell getprop ro.crypto.state
  adb shell getprop ro.crypto.type
  ```

  Confirm that `ro.crypto.state` returns `encrypted` and `ro.crypto.type` returns `file`.

### Limitations (Android)

- After the user unlocks the device for the first time following boot, credential-encrypted files remain accessible to the owning application process even when the screen is locked again. Rooted devices or unlocked debug environments can bypass app sandbox isolation.
- Android Auto Backup (cloud backup), device-to-device transfers, shared external storage, and third-party sync applications can copy store files outside the private encrypted sandbox. Exclude sensitive store directories from backups (`android:allowBackup="false"` or explicit `dataExtractionRules` / `fullBackupContent` rules).
- A device without a lock screen PIN, pattern, or password offers weak key protection if lost or stolen.

---

## 5. Permission Checks (Unix)

Starting in Cretula `0.2`, on Unix platforms, newly created store files (such as `.vlog`, `.vidx`, temporary files, publish outputs, device pack-state files, and scratch copies) are created owner-only with mode `0600`, and newly created directories (such as device pack-state directories) are created owner-only with mode `0700`.

Opening a store for writing narrows its existing log, index, lock files (`<name>.lock`, `<name>.open`), and the files an interrupted rewrite left beside them to `0600`. The open is refused if one of them is a symbolic link or anything else that is not a regular file, or if its mode cannot be changed (for example, the file belongs to another account). A read-only open changes nothing.

A writable open also checks the store's directory: it must not be a symbolic link and must belong to the account that opens it, or be a sticky directory of that account or of `root` (such as `/private/tmp`); group and other write permissions are taken off a directory of the account's own without the sticky bit, and any other directory refuses the open. On macOS `/tmp` is a symbolic link, so a store directly in `/tmp` must be opened as `/private/tmp`. A directory created under `0.1.0` that passes these rules keeps the read and search bits the process `umask` gave it. The exact rules are in `docs/security/FACTS.md`, File permissions.

To tighten a store created with `0.1.0` without opening it for writing, or to tighten its directory:

```sh
chmod 700 /path/to/store
chmod 600 /path/to/store/*
```

`*` does not match names that start with a dot. A compare, refresh, or publish that was killed can leave a hidden directory holding a whole copy of a store (`.<file name>.compare-*`, `.j1ci-*`, `.ddpub-*`); list them with `ls -a` and delete them. A purge does not remove them (see `docs/security/FACTS.md`, Erasure).

### Checking permissions with `ls -l`

Inspect both the containing directory and the store files inside it:

```sh
ls -ld /path/to/store
ls -l /path/to/store
```

Expected mode strings are `drwx------` (`0700`) for the directory and `-rw-------` (`0600`) for each store file:

```text
drwx------  4 alice  staff   128 Dec  4 09:00 /path/to/store
-rw-------  1 alice  staff  4096 Dec  4 09:00 store.vidx
-rw-------  1 alice  staff 65536 Dec  4 09:00 store.vlog
```

### Checking permissions with `stat`

On Linux (GNU `stat`):

```sh
stat -c '%a %U:%G %n' /path/to/store /path/to/store/*
```

Example output:

```text
700 alice:alice /path/to/store
600 alice:alice /path/to/store/store.vidx
600 alice:alice /path/to/store/store.vlog
```

On macOS / BSD (`stat`):

```sh
stat -f '%Lp %Su:%Sg %N' /path/to/store /path/to/store/*
```

Example output:

```text
700 alice:staff /path/to/store
600 alice:staff /path/to/store/store.vidx
600 alice:staff /path/to/store/store.vlog
```

Any group or world permission bits (for example `644`, `640`, or `755`) indicate that other local accounts may be able to read the directory or store files; tighten them with `chmod 700` / `chmod 600` as shown above.

### Access control lists (macOS)

Cretula checks the owner and the mode bits only; it does not read or remove access control lists (ACLs). On macOS an ACL's allow entries grant access whatever the mode bits say, and files created in a directory with an inheritable ACL take that ACL, so a store file at `0600` can still be readable and writable by the accounts the ACL names. Sharing a folder with another user in the Finder's Sharing & Permissions sets such an ACL. A `+` after the mode string marks an ACL; `ls -e` lists its entries:

```sh
ls -led /path/to/store
ls -le /path/to/store
```

```text
drwx------+ 4 alice  staff   128 Dec  4 09:00 /path/to/store
 0: group:everyone inherited allow list,add_file,search,delete,add_subdirectory,delete_child,file_inherit,directory_inherit
```

To remove the ACLs from the directory and every file in it (also the hidden ones), with the store closed:

```sh
chmod -R -N /path/to/store
```

Files created later in that directory then get no ACL from it. The ACL of the directory above is not changed; files and directories created directly in it still inherit it. On Linux, POSIX ACL entries for other users and groups are limited by the group permission bits, which `0600` clears.
