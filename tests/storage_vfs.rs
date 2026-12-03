// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! File layer tests: the same checks on `OsVfs`, `MemVfs`, and `CrashVfs`,
//! then the crash model of `CrashVfs`.

#![cfg(feature = "store")]

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cretula::rand::SplitMix64;
use cretula::storage::crash::{CrashPlan, CrashVfs, PendingOp, WriteFate};
use cretula::storage::vfs::{Event, FaultOp, MemVfs, OpenMode, OsVfs, Vfs, VfsFile};

fn read_all<F: VfsFile>(f: &F) -> Vec<u8> {
    let mut buf = vec![0u8; f.len().expect("len") as usize];
    f.read_exact_at(&mut buf, 0).expect("read");
    buf
}

fn kind<T>(r: std::io::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

/// Checks every file system must pass. Follows the replacement protocol:
/// every handle on a file is closed before it is renamed or replaced, so it
/// holds on Windows too.
fn exercise<V: Vfs>(vfs: &V, dir: &Path) {
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    let c = dir.join("c.bin");
    assert_eq!(kind(vfs.open(&a, OpenMode::ReadWrite)), Some(ErrorKind::NotFound));
    assert_eq!(kind(vfs.open(&a, OpenMode::ReadOnly)), Some(ErrorKind::NotFound));
    {
        let f = vfs.open(&a, OpenMode::Create).expect("create");
        assert!(f.is_empty().expect("empty"));
        f.write_at(b"hello", 0).expect("write");
        f.write_at(b"world", 10).expect("write gap");
        assert_eq!(f.len().expect("len"), 15);
        assert_eq!(read_all(&f), b"hello\0\0\0\0\0world");
        let mut short = [0u8; 8];
        assert_eq!(f.read_at(&mut short, 12).expect("read tail"), 3);
        assert_eq!(&short[..3], b"rld");
        assert_eq!(f.read_at(&mut short, 100).expect("read past end"), 0);
        let mut over = [0u8; 4];
        assert_eq!(kind(f.read_exact_at(&mut over, 13)), Some(ErrorKind::UnexpectedEof));
        f.set_len(5).expect("truncate");
        assert_eq!(read_all(&f), b"hello");
        f.sync().expect("sync");
        vfs.sync_dir(dir).expect("sync dir");

        // Modes: Create never truncates, CreateNew refuses an existing file,
        // ReadOnly refuses writes.
        let g = vfs.open(&a, OpenMode::Create).expect("reopen");
        assert_eq!(read_all(&g), b"hello");
        assert_eq!(kind(vfs.open(&a, OpenMode::CreateNew)), Some(ErrorKind::AlreadyExists));
        let ro = vfs.open(&a, OpenMode::ReadOnly).expect("read only");
        assert_eq!(read_all(&ro), b"hello");
        assert!(ro.write_at(b"x", 0).is_err());
        drop(ro);

        // Locks belong to handles.
        assert!(f.try_lock().expect("lock"));
        assert!(!g.try_lock().expect("lock 2"));
        assert!(!g.try_lock_shared().expect("shared 2"));
        f.unlock().expect("unlock");
        assert!(g.try_lock_shared().expect("shared 2"));
        let h = vfs.open(&a, OpenMode::ReadWrite).expect("open 3");
        assert!(h.try_lock_shared().expect("shared 3"));
        assert!(!f.try_lock().expect("exclusive while shared"));
        g.unlock().expect("unlock");
        drop(h);
        assert!(f.try_lock().expect("lock after close"));
        f.unlock().expect("unlock");
    }

    vfs.rename(&a, &b).expect("rename");
    assert_eq!(kind(vfs.open(&a, OpenMode::ReadWrite)), Some(ErrorKind::NotFound));
    assert_eq!(read_all(&vfs.open(&b, OpenMode::ReadOnly).expect("open b")), b"hello");
    {
        let n = vfs.open(&c, OpenMode::CreateNew).expect("create new");
        n.write_at(b"new", 0).expect("write c");
        n.sync().expect("sync c");
    }
    vfs.rename(&c, &b).expect("rename over");
    vfs.sync_dir(dir).expect("sync dir");
    assert_eq!(read_all(&vfs.open(&b, OpenMode::ReadOnly).expect("open b")), b"new");
    vfs.remove(&b).expect("remove");
    assert_eq!(kind(vfs.remove(&b)), Some(ErrorKind::NotFound));
    assert_eq!(kind(vfs.rename(&a, &b)), Some(ErrorKind::NotFound));
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("cretula-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn os_vfs() {
    let dir = temp_dir("vfs");
    exercise(&OsVfs, &dir);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// Unix: a rename over a file that is still open succeeds, and the open
/// handle keeps the old file.
#[cfg(unix)]
#[test]
fn os_vfs_rename_over_open_file() {
    let dir = temp_dir("vfs-open");
    let vfs = OsVfs;
    let (t, p) = (dir.join("target"), dir.join("pending"));
    let old = vfs.open(&t, OpenMode::CreateNew).expect("create");
    old.write_at(b"old", 0).expect("write");
    vfs.open(&p, OpenMode::CreateNew).expect("create").write_at(b"new", 0).expect("write");
    vfs.rename(&p, &t).expect("rename over open file");
    assert_eq!(read_all(&old), b"old");
    assert_eq!(read_all(&vfs.open(&t, OpenMode::ReadOnly).expect("open")), b"new");
    drop(old);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

/// Windows: replacing a file that another handle has open fails, which is
/// why the replacement protocol closes every handle first.
#[cfg(windows)]
#[test]
fn os_vfs_rename_over_open_file() {
    let dir = temp_dir("vfs-open");
    let vfs = OsVfs;
    let (t, p) = (dir.join("target"), dir.join("pending"));
    let old = vfs.open(&t, OpenMode::CreateNew).expect("create");
    old.write_at(b"old", 0).expect("write");
    vfs.open(&p, OpenMode::CreateNew).expect("create").write_at(b"new", 0).expect("write");
    assert!(vfs.rename(&p, &t).is_err(), "replacing an open file must fail on Windows");
    drop(old);
    vfs.rename(&p, &t).expect("rename after closing");
    assert_eq!(read_all(&vfs.open(&t, OpenMode::ReadOnly).expect("open")), b"new");
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn mem_vfs() {
    let vfs = MemVfs::new();
    exercise(&vfs, Path::new("/m"));
    assert!(vfs.paths().is_empty());
}

#[test]
fn crash_vfs_behaves_like_a_file_system() {
    exercise(&CrashVfs::new(Path::new("/c")), Path::new("/c"));
}

#[test]
fn crash_vfs_is_one_directory() {
    let vfs = CrashVfs::new(Path::new("/c"));
    assert_eq!(kind(vfs.open(Path::new("/elsewhere/x"), OpenMode::Create)), Some(ErrorKind::InvalidInput));
    assert_eq!(kind(vfs.open(Path::new("/c/sub/x"), OpenMode::Create)), Some(ErrorKind::InvalidInput));
    assert_eq!(kind(vfs.sync_dir(Path::new("/elsewhere"))), Some(ErrorKind::InvalidInput));
    vfs.open(Path::new("/c/x"), OpenMode::Create).expect("inside");
    assert_eq!(kind(vfs.rename(Path::new("/c/x"), Path::new("/d/x"))), Some(ErrorKind::InvalidInput));
}

#[test]
fn mem_handles_survive_rename_and_remove() {
    let vfs = MemVfs::new();
    let p = Path::new("/d/x");
    let f = vfs.open(p, OpenMode::Create).expect("create");
    f.write_at(b"abc", 0).expect("write");
    vfs.rename(p, Path::new("/d/y")).expect("rename");
    f.write_at(b"d", 3).expect("write after rename");
    assert_eq!(vfs.contents(Path::new("/d/y")), Some(b"abcd".to_vec()));
    vfs.remove(Path::new("/d/y")).expect("remove");
    assert_eq!(read_all(&f), b"abcd");
    assert!(vfs.paths().is_empty());
}

#[test]
fn mem_fault_injection() {
    let vfs = MemVfs::new();
    let f = vfs.open(Path::new("/f"), OpenMode::Create).expect("create");
    vfs.fail_op(FaultOp::Write, 1, ErrorKind::StorageFull);
    f.write_at(b"one", 0).expect("first write");
    assert_eq!(kind(f.write_at(b"two", 0)), Some(ErrorKind::StorageFull));
    assert_eq!(read_all(&f), b"one");
    f.write_at(b"three", 0).expect("fault is one-shot");
    vfs.fail_write_partial(0, 2, ErrorKind::StorageFull);
    assert_eq!(kind(f.write_at(b"XYZW", 1)), Some(ErrorKind::StorageFull));
    assert_eq!(read_all(&f), b"tXYee");
}

const DIR: &str = "/s";

fn path(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

fn crash_vfs() -> CrashVfs {
    CrashVfs::new(Path::new(DIR))
}

fn file(vfs: &CrashVfs, name: &str) -> Option<Vec<u8>> {
    vfs.contents(&path(name))
}

#[test]
fn crash_unsynced_write_is_kept_or_lost() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("a"), OpenMode::Create).expect("create");
    f.write_at(b"AAAA", 0).expect("write");
    f.sync().expect("sync");
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    f.write_at(b"BB", 0).expect("write");
    vfs.mark("acknowledged");
    assert!(matches!(vfs.events().last(), Some(Event::Mark(m)) if m == "acknowledged"));
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.unsynced().len(), 1);
    assert!(cp.pending_dir_ops().is_empty());
    let plans = cp.all_plans(8).expect("enumerable");
    assert_eq!(plans.len(), 2);
    let mut seen: Vec<Vec<u8>> = plans.iter().map(|p| file(&cp.recover(p).expect("recover"), "a").expect("file")).collect();
    seen.sort();
    assert_eq!(seen, vec![b"AAAA".to_vec(), b"BBAA".to_vec()]);
    let empty = vfs.crash_at(0).recover(&vfs.crash_at(0).keep_all()).expect("recover");
    assert!(empty.paths().is_empty());
}

#[test]
fn crash_create_needs_dir_sync() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("new"), OpenMode::CreateNew).expect("create");
    f.write_at(b"data", 0).expect("write");
    f.sync().expect("sync");
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.unsynced().len(), 0);
    assert_eq!(cp.pending_dir_ops().len(), 1);
    let outcomes: Vec<Option<Vec<u8>>> = cp
        .all_plans(8)
        .expect("enumerable")
        .iter()
        .map(|p| file(&cp.recover(p).expect("recover"), "new"))
        .collect();
    assert_eq!(outcomes, vec![None, Some(b"data".to_vec())]);
}

type MainAndTmp = (Option<Vec<u8>>, Option<Vec<u8>>);

#[test]
fn crash_rename_without_dir_sync_may_revert() {
    let vfs = crash_vfs();
    {
        let main = vfs.open(&path("main"), OpenMode::Create).expect("create");
        main.write_at(b"old", 0).expect("write");
        main.sync().expect("sync");
    }
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    {
        let tmp = vfs.open(&path("main.tmp"), OpenMode::CreateNew).expect("create tmp");
        tmp.write_at(b"new", 0).expect("write");
        tmp.sync().expect("sync");
    }
    vfs.rename(&path("main.tmp"), &path("main")).expect("rename");
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.pending_dir_ops().len(), 2);
    let mut seen: Vec<MainAndTmp> = Vec::new();
    for p in cp.all_plans(8).expect("enumerable") {
        let r = cp.recover(&p).expect("recover");
        seen.push((file(&r, "main"), file(&r, "main.tmp")));
    }
    assert_eq!(
        seen,
        vec![
            (Some(b"old".to_vec()), None),
            (Some(b"old".to_vec()), Some(b"new".to_vec())),
            (Some(b"new".to_vec()), None),
        ]
    );
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    let cp = vfs.crash_at(vfs.boundaries());
    let r = cp.recover(&cp.lose_all()).expect("recover");
    assert_eq!(file(&r, "main"), Some(b"new".to_vec()));
}

#[test]
fn crash_torn_write_by_independent_sectors() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("t"), OpenMode::Create).expect("create");
    f.write_at(&[0xAA; 1024], 0).expect("write");
    f.sync().expect("sync");
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    f.write_at(&[0xBB; 1024], 256).expect("write");
    let cp = vfs.crash_at(vfs.boundaries());
    let torn = |keep: Vec<bool>| {
        let plan = CrashPlan {
            fates: vec![WriteFate::Torn { unit: 512, keep }],
            order: Vec::new(),
            dir_ops_kept: 0,
        };
        file(&cp.recover(&plan).expect("recover"), "t").expect("file")
    };
    // The write covers sectors 0 (256..512), 1 (512..1024), 2 (1024..1280).
    let first = torn(vec![true, false, false]);
    assert!(first[..256].iter().all(|b| *b == 0xAA));
    assert!(first[256..512].iter().all(|b| *b == 0xBB));
    assert!(first[512..1024].iter().all(|b| *b == 0xAA));
    assert_eq!(first.len(), 1024);
    let last = torn(vec![false, false, true]);
    assert!(last[..1024].iter().all(|b| *b == 0xAA));
    assert!(last[1024..].iter().all(|b| *b == 0xBB));
    assert_eq!(last.len(), 1280);
    assert_eq!(torn(vec![true; 3]), {
        let mut v = vec![0xAA; 256];
        v.extend_from_slice(&[0xBB; 1024]);
        v
    });

    // Sectors 0 and 64 of a long write are chosen independently.
    let g = vfs.open(&path("long"), OpenMode::Create).expect("create");
    g.write_at(&vec![0xCC; 512 * 65], 0).expect("write");
    let cp = vfs.crash_at(vfs.boundaries());
    let mut keep = vec![false; 65];
    keep[0] = true;
    let plan = CrashPlan {
        fates: vec![WriteFate::Lost, WriteFate::Torn { unit: 512, keep }],
        order: Vec::new(),
        dir_ops_kept: 1,
    };
    let data = file(&cp.recover(&plan).expect("recover"), "long").expect("file");
    assert_eq!(data.len(), 512, "sector 64 is lost although sector 0 survives");
}

#[test]
fn crash_overlapping_writes_can_arrive_in_either_order() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("o"), OpenMode::Create).expect("create");
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    f.write_at(b"1111", 0).expect("write");
    f.write_at(b"22", 2).expect("write");
    f.write_at(b"3", 10).expect("write");
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.overlapping_pairs(), vec![(0, 1)]);
    let mut seen: Vec<Vec<u8>> = cp
        .all_plans(8)
        .expect("enumerable")
        .iter()
        .filter(|p| p.fates.iter().all(|f| *f == WriteFate::Kept))
        .map(|p| file(&cp.recover(p).expect("recover"), "o").expect("file"))
        .collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen, vec![b"1111\0\0\0\0\0\x003".to_vec(), b"1122\0\0\0\0\0\x003".to_vec()]);
    let bad = CrashPlan {
        order: vec![0, 0, 1],
        ..cp.keep_all()
    };
    assert_eq!(kind(cp.recover(&bad)), Some(ErrorKind::InvalidInput));
}

#[test]
fn crash_partial_write_then_error() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("p"), OpenMode::Create).expect("create");
    f.write_at(b"ABCDEFGH", 0).expect("write");
    f.sync().expect("sync");
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    vfs.fail_write_partial(0, 3, ErrorKind::StorageFull);
    assert_eq!(kind(f.write_at(b"xyzxyz", 2)), Some(ErrorKind::StorageFull));
    assert_eq!(read_all(&f), b"ABxyzFGH");
    let ev = vfs.events();
    assert!(matches!(ev.last(), Some(Event::Failed { op: FaultOp::Write })));
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.unsynced(), &[PendingOp::Write { node: 0, off: 2, data: b"xyz".to_vec() }]);
    let mut seen: Vec<Vec<u8>> = cp
        .all_plans(8)
        .expect("enumerable")
        .iter()
        .map(|p| file(&cp.recover(p).expect("recover"), "p").expect("file"))
        .collect();
    seen.sort();
    assert_eq!(seen, vec![b"ABCDEFGH".to_vec(), b"ABxyzFGH".to_vec()]);
}

#[test]
fn crash_failed_sync_leaves_data_unsynced() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("s"), OpenMode::Create).expect("create");
    vfs.sync_dir(Path::new(DIR)).expect("sync dir");
    f.write_at(b"x", 0).expect("write");
    vfs.fail_op(FaultOp::Sync, 0, ErrorKind::Other);
    assert!(f.sync().is_err());
    assert!(matches!(vfs.events().last(), Some(Event::Failed { op: FaultOp::Sync })));
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.unsynced().len(), 1);
    assert!(matches!(cp.unsynced().first(), Some(PendingOp::Write { off: 0, .. })));
    f.sync().expect("second sync");
    assert_eq!(vfs.crash_at(vfs.boundaries()).unsynced().len(), 0);
}

#[test]
fn crash_enumeration_counts_and_limits() {
    let vfs = crash_vfs();
    let f = vfs.open(&path("e"), OpenMode::Create).expect("create");
    for i in 0..5u64 {
        f.write_at(&[i as u8], i).expect("write");
    }
    let cp = vfs.crash_at(vfs.boundaries());
    assert_eq!(cp.unsynced().len(), 5);
    assert_eq!(cp.pending_dir_ops().len(), 1);
    assert!(cp.overlapping_pairs().is_empty());
    assert_eq!(cp.all_plans(8).expect("enumerable").len(), 32 * 2);
    assert!(cp.all_plans(4).is_none());
    let bad = CrashPlan {
        fates: vec![WriteFate::Kept],
        order: Vec::new(),
        dir_ops_kept: 0,
    };
    assert_eq!(kind(cp.recover(&bad)), Some(ErrorKind::InvalidInput));
}

#[test]
fn crash_every_boundary_of_a_random_workload() {
    let mut rng = SplitMix64::new(0xC4A5_0001);
    let vfs = crash_vfs();
    let names = ["x", "y", "z"];
    let mut handles = Vec::new();
    for n in names {
        handles.push(vfs.open(&path(n), OpenMode::Create).expect("create"));
    }
    for _ in 0..200 {
        let i = rng.next_below(3) as usize;
        let f = &handles[i];
        match rng.next_below(10) {
            0..=5 => {
                let off = rng.next_below(64);
                let len = 1 + rng.next_below(16) as usize;
                let byte = rng.next_u64() as u8;
                f.write_at(&vec![byte; len], off).expect("write");
            }
            6 => f.set_len(rng.next_below(80)).expect("set len"),
            7 | 8 => f.sync().expect("sync"),
            _ => vfs.sync_dir(Path::new(DIR)).expect("sync dir"),
        }
    }
    let live: Vec<Option<Vec<u8>>> = names.iter().map(|n| file(&vfs, n)).collect();
    let total = vfs.boundaries();
    let end = vfs.crash_at(total);
    let all_kept = end.recover(&end.keep_all()).expect("recover");
    let kept: Vec<Option<Vec<u8>>> = names.iter().map(|n| file(&all_kept, n)).collect();
    assert_eq!(kept, live, "keeping everything must reproduce the live state");
    for at in 0..=total {
        let cp = vfs.crash_at(at);
        let plan = cp.random_plan(&mut rng, 512);
        let r = cp.recover(&plan).expect("recover");
        let again = r.crash_at(0);
        let r2 = again.recover(&again.lose_all()).expect("recover again");
        for n in names {
            assert_eq!(file(&r, n), file(&r2, n), "boundary {at}");
        }
    }
}
