// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! dump into the managed file table, the strict loader, and
//! the dump marker in the store.

#![cfg(feature = "store")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::dump::{
    self, BadReason, Body, DumpOptions, Guard, Item, Layout, Partition, Plan, WriteReport,
};
use cretula::hash::sha256::sha256;
use cretula::hashing::{self, write_nodes};
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, Durability, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::{Report, Revert, SystemRecord};

const STARTED: i64 = 1_764_201_600_000; // 2025-11-27 UTC

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("e5b-dump-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("tmp dir");
    p
}

struct Nonces(u64);

impl Nonces {
    fn next(&mut self) -> [u8; 16] {
        self.0 += 1;
        let d = sha256(&self.0.to_be_bytes());
        let mut n = [0u8; 16];
        n.copy_from_slice(&d[..16]);
        n
    }
}

fn rec(n: &mut Nonces, table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(name, value)| Field {
                name: name.to_owned(),
                nonce: n.next(),
                value,
            })
            .collect(),
    }
}

fn s(v: &str) -> Value {
    Value::Str(v.to_owned())
}

fn layout() -> Layout {
    Layout::new()
        .with("stall", Partition::ByScope { field: "region".into() })
        .with("talk", Partition::ByScopeAndOrigin { field: "region".into() })
        .with("note", Partition::Single)
}

fn header(name: &str, started_ms: i64) -> Session {
    Session {
        actor: name.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: format!("test:{name}"),
        instruction_hash: Hash(sha256(name.as_bytes())),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms,
    }
}

fn sys<T: SystemRecord>(n: &mut Nonces, v: &T) -> Record {
    v.to_record(&mut || Ok(n.next())).expect("system record")
}

/// A snapshot with normal, settings, system, and masked records.
fn sample() -> (Vec<Item>, Hash, Hash) {
    let mut n = Nonces(0);
    let mut items = Vec::new();
    let body = "Hang on, the code went\nto my old phone. \u{05e9}\u{05dc}\u{05d5}\u{05dd} \u{1f600} back\\slash\n";
    items.push(rec(&mut n, "stall", "s001", vec![("region", s("gb-ie")), ("weight", Value::Int(3)), ("body", s(body))]));
    items.push(rec(&mut n, "stall", "s002", vec![("region", s("gb-ie")), ("ratio", Value::Num("1.50".into()))]));
    items.push(rec(&mut n, "stall", "s003", vec![("region", s("jp")), ("tags", Value::List(vec![s("a"), Value::Int(1)]))]));
    let held = rec(&mut n, "stall", "s004", vec![("region", s("jp")), ("secret", s("0900-000-000"))]);
    let held_hash = held.hash().expect("hash");
    items.push(held);
    items.push(rec(
        &mut n,
        "talk",
        "t001",
        vec![("_origin", s("0123456789ab")), ("region", s("jp")), ("line", s("moshi"))],
    ));
    items.push(rec(&mut n, "note", "n1", vec![("title", s("hello"))]));
    items.push(rec(&mut n, "_policy", "p", vec![("max", Value::Int(10))]));
    let h = header("alice", STARTED);
    let sid = h.id().expect("id");
    items.push(sys(&mut n, &h));
    let rv = Revert {
        session: sid,
        by_session: sid,
        reason: "test".to_owned(),
    };
    items.push(sys(&mut n, &rv));
    let rep = Report {
        hash: Hash(sha256(b"report")),
        body: b"body".to_vec(),
    };
    items.push(rep.to_record(&mut || Ok(n.next())).expect("report"));
    let mut out: Vec<Item> = items.into_iter().map(|r| Item::full(r).expect("item")).collect();
    // A masked user record (path recorded) and a masked revert (path from id).
    let gone = rec(&mut n, "stall", "s005", vec![("region", s("gb-ie")), ("x", Value::Int(1))]);
    out.push(Item::masked(gone.mask().expect("mask")));
    let rv2 = Revert {
        session: sid,
        by_session: sid,
        reason: "masked".to_owned(),
    };
    out.push(Item::masked(sys(&mut n, &rv2).mask().expect("mask")));
    (out, held_hash, sid)
}

/// Paths the replay state would have recorded for masked versions.
fn recorded(table: &str, id: &str) -> Option<String> {
    match (table, id) {
        ("stall", "s005") => Some("db/stall/gb-ie.vtx".to_owned()),
        ("stall", "s004") => Some("db/stall/jp.vtx".to_owned()),
        _ => None,
    }
}

fn plan_sample(items: Vec<Item>, held: Hash) -> Plan {
    let l = layout();
    let is_held = move |h: &Hash| *h == held;
    let opts = DumpOptions {
        layout: &l,
        held: Some(&is_held),
        masked_path: Some(&recorded),
    };
    dump::plan(items, &opts).expect("plan")
}

fn db_root_of(items: &[Item]) -> Hash {
    let mut per: BTreeMap<String, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for it in items {
        per.entry(it.table().to_owned())
            .or_default()
            .push((it.id().as_bytes().to_vec(), it.hash));
    }
    let mut roots = Vec::new();
    for (t, mut e) in per {
        e.sort();
        roots.push((t, prolly::build(&e).expect("build").root));
    }
    let pairs: Vec<(&str, Hash)> = roots.iter().map(|(t, h)| (t.as_str(), *h)).collect();
    hashing::db_root(&pairs).expect("db root")
}

fn files_on_disk(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).expect("read dir") {
            let e = e.expect("entry");
            let p = e.path();
            if e.file_type().expect("type").is_dir() {
                stack.push(p);
            } else {
                let rel = p.strip_prefix(root).expect("rel").to_string_lossy().replace('\\', "/");
                out.insert(rel, fs::read(&p).expect("read"));
            }
        }
    }
    out
}

fn gbie_text(plan: &Plan) -> String {
    String::from_utf8(plan.get("db/stall/gb-ie.vtx").expect("gb-ie").to_vec()).expect("utf8")
}

#[test]
fn paths_and_bytes_of_normal_system_and_masked_records() {
    let (items, held, sid) = sample();
    let plan = plan_sample(items, held);
    let paths: Vec<&str> = plan.files().map(|(p, _)| p).collect();
    let sh = sid.to_hex();
    let mut want = vec![
        "db/_policy.vtx".to_owned(),
        format!("db/_sessions/2025-11/{}.vtx", &sh[..12]),
        "db/note.vtx".to_owned(),
        "db/stall/gb-ie.vtx".to_owned(),
        "db/stall/jp.vtx".to_owned(),
        "db/talk/jp/0123456789ab.vtx".to_owned(),
    ];
    let report_id = Hash(sha256(b"report")).to_hex();
    want.push(format!("db/_reports/{}/{}.vtx", &report_id[..2], &report_id[..12]));
    for p in &paths {
        if p.starts_with("db/_reverts/") {
            let parts: Vec<&str> = p.split('/').collect();
            assert_eq!(parts.len(), 4, "{p}");
            assert_eq!(parts[2].len(), 2, "{p}");
            assert!(parts[3].len() == 12 + 4 && parts[3].starts_with(parts[2]), "{p}");
            want.push((*p).to_owned());
        }
    }
    want.sort();
    assert_eq!(paths, want.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(want.iter().any(|p| p.starts_with("db/_reverts/")));

    // Bytes of the one-file table.
    let note = std::str::from_utf8(plan.get("db/note.vtx").expect("note")).expect("utf8");
    assert!(note.starts_with("cretula-text 1 table=note scope=_\n\nrecord n1\n@ title\n~ "), "{note}");
    assert!(note.ends_with("\n= \"hello\"\n/ title\nend\n"), "{note}");
    let (all, _, _) = sample();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let n1 = all.iter().find(|i| i.id() == "n1").expect("n1");
    let Body::Full(n1r) = &n1.body else { panic!("full") };
    let want_note = format!(
        "cretula-text 1 table=note scope=_\n\nrecord n1\n@ title\n~ {}\n= \"hello\"\n/ title\nend\n",
        hex(&n1r.fields[0].nonce)
    );
    assert_eq!(note, want_note);
    let s005 = all.iter().find(|i| i.id() == "s005").expect("s005");
    let Body::Masked(m) = &s005.body else { panic!("masked") };
    let block = format!(
        "masked s005 v1:{}\nleaf region {}\nleaf x {}\nend\n",
        s005.hash.to_hex(),
        m.fields[0].1.to_hex(),
        m.fields[1].1.to_hex()
    );
    assert!(gbie_text(&plan).ends_with(&format!("\n{block}")), "{}", gbie_text(&plan));
    // The held record and the recorded masked record are masked blocks;
    // the live ones keep their values.
    let gbie = std::str::from_utf8(plan.get("db/stall/gb-ie.vtx").expect("gb-ie")).expect("utf8");
    assert!(gbie.contains("record s001\n") && gbie.contains("masked s005 v1:"), "{gbie}");
    assert!(gbie.contains("=|\n| Hang on, the code went\n| to my old phone."), "{gbie}");
    let jp = std::str::from_utf8(plan.get("db/stall/jp.vtx").expect("jp")).expect("utf8");
    assert!(jp.contains(&format!("masked s004 v1:{}", held.to_hex())), "{jp}");
    assert!(!jp.contains("0900-000-000"), "held value leaked: {jp}");
    // Records are in id order within a file and the digest is stable.
    let again = plan_sample(sample().0, held);
    assert_eq!(again, plan);
}

#[test]
fn dump_then_load_gives_the_same_records_and_root() {
    let dir = tmp("roundtrip");
    let (items, held, _) = sample();
    let root_before = db_root_of(&items);
    let plan = plan_sample(items.clone(), held);
    let rep = dump::write_dir(&dir, &plan, Guard::default()).expect("write");
    assert_eq!(rep.written.len(), plan.len());
    // W2-0 (1): every dump file is its owner's alone.
    #[cfg(unix)]
    for rel in &rep.written {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(dir.join(rel)).expect("dump file").permissions().mode() & 0o777, 0o600, "{rel}");
    }
    let l = layout();
    let snap = dump::load_dir(&dir, Some(&l)).expect("load");
    snap.check_strict().expect("strict");
    assert!(snap.warnings.is_empty(), "{:?}", snap.warnings);
    let loaded = snap.items().expect("items");
    assert_eq!(loaded.len(), items.len());
    assert_eq!(db_root_of(&loaded), root_before, "R3: same root after dump and load");
    // Held records come back masked with the same hash.
    let s004 = loaded.iter().find(|i| i.id() == "s004").expect("s004");
    assert!(matches!(s004.body, Body::Masked(_)) && s004.hash == held);
    // Dumping what was loaded gives the same bytes (R1 on the file table).
    let plan2 = plan_sample(loaded, held);
    assert_eq!(plan2.digest(), plan.digest());
    let disk = files_on_disk(&dir);
    let want: BTreeMap<String, Vec<u8>> = plan.files().map(|(p, b)| (p.to_owned(), b.to_vec())).collect();
    assert_eq!(disk, want);
    // The loader is a record source for the pack builder.
    use cretula::build::RecordSource;
    assert!(snap.table_names().contains(&"stall".to_owned()));
    let rows = snap.records_of("stall").expect("rows");
    assert!(rows.iter().any(|(scope, r)| scope == "jp" && r.id() == "s003"));
    fs::remove_dir_all(&dir).ok();
}

fn change_weight(items: &mut [Item], id: &str, v: i64) {
    for it in items.iter_mut() {
        if it.id() == id
            && let Body::Full(r) = &mut it.body
        {
            for f in &mut r.fields {
                if f.name == "weight" {
                    f.value = Value::Int(v);
                    f.nonce = [9; 16];
                }
            }
            it.hash = r.hash().expect("hash");
        }
    }
}

#[test]
fn only_changed_files_are_rewritten_and_empty_files_go() {
    let dir = tmp("incremental");
    let (mut items, held, _) = sample();
    let a = plan_sample(items.clone(), held);
    dump::write_dir(&dir, &a, Guard::default()).expect("write a");
    let before = files_on_disk(&dir);
    change_weight(&mut items, "s001", 4);
    let b = plan_sample(items.clone(), held);
    let guard = Guard {
        marker: Some(a.digest()),
        previous: None,
    };
    let rep = dump::write_dir(&dir, &b, guard).expect("write b");
    assert_eq!(rep.written, vec!["db/stall/gb-ie.vtx".to_owned()]);
    assert_eq!(rep.unchanged, b.len() - 1);
    assert!(rep.deleted.is_empty());
    let after = files_on_disk(&dir);
    for (p, bytes) in &before {
        if p != "db/stall/gb-ie.vtx" {
            assert_eq!(after.get(p), Some(bytes), "{p} changed");
        }
    }
    // Same plan again: nothing written.
    let rep = dump::write_dir(&dir, &b, Guard { marker: Some(b.digest()), previous: None }).expect("again");
    assert!(rep.written.is_empty() && rep.deleted.is_empty());
    // Drop the only note and the only talk record: their files and the
    // emptied directories go; nothing else is touched.
    items.retain(|i| i.id() != "n1" && i.id() != "t001");
    let c = plan_sample(items, held);
    let rep: WriteReport = dump::write_dir(&dir, &c, Guard { marker: Some(b.digest()), previous: None }).expect("c");
    assert_eq!(rep.deleted, vec!["db/note.vtx".to_owned(), "db/talk/jp/0123456789ab.vtx".to_owned()]);
    assert!(rep.written.is_empty());
    assert!(!dir.join("db/talk").exists(), "emptied directories are removed");
    assert!(dir.join("db/stall").exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_input_fails_before_any_write() {
    let (items, held, _) = sample();
    let l = Layout::new().with_default(Partition::Single);
    let mut n = Nonces(1000);
    let code = |r: Result<Plan, cretula::Error>| r.map(|_| ()).map_err(|e| e.code());
    // Upper-case table name: not a managed segment.
    let upper = vec![Item::full(rec(&mut n, "Stall", "x", vec![("a", Value::Int(1))])).expect("item")];
    assert_eq!(code(dump::plan(upper, &DumpOptions::new(&l))), Err("Invalid"));
    // Scope values that are not segments, including a reserved name.
    for bad in ["con", "../x", "a/b", "", "UP", ".a"] {
        let it = vec![Item::full(rec(&mut n, "stall", "x", vec![("region", s(bad))])).expect("item")];
        assert_eq!(code(dump::plan(it, &DumpOptions::new(&layout()))), Err("Invalid"), "{bad:?}");
    }
    // The same (table, id) twice.
    let r = rec(&mut n, "note", "dup", vec![("a", Value::Int(1))]);
    let twice = vec![Item::full(r.clone()).expect("item"), Item::full(r).expect("item")];
    assert_eq!(code(dump::plan(twice, &DumpOptions::new(&l))), Err("Invalid"));
    // A masked user record or session header with no recorded path.
    let masked: Vec<Item> = items.iter().filter(|i| i.id() == "s005").cloned().collect();
    assert_eq!(code(dump::plan(masked, &DumpOptions::new(&layout()))), Err("Invalid"));
    let sess: Vec<Item> = items
        .iter()
        .filter(|i| i.table() == "_sessions")
        .map(|i| match &i.body {
            Body::Full(r) => Item::masked(r.mask().expect("mask")),
            Body::Masked(m) => Item::masked(m.clone()),
        })
        .collect();
    assert_eq!(code(dump::plan(sess, &DumpOptions::new(&layout()))), Err("Invalid"));
    // A table with no partition setting.
    let other = vec![Item::full(rec(&mut n, "other", "x", vec![("a", Value::Int(1))])).expect("item")];
    assert_eq!(code(dump::plan(other, &DumpOptions::new(&layout()))), Err("Invalid"));

    // A managed file that does not parse stops the dump before it writes.
    let dir = tmp("bad");
    fs::create_dir_all(dir.join("db/stall")).expect("mkdir");
    fs::write(dir.join("db/stall/gb-ie.vtx"), b"half edited <<<<<<<\n").expect("write");
    fs::write(dir.join("db/README.md"), b"not ours\n").expect("write");
    let plan = plan_sample(items.clone(), held);
    let err = dump::write_dir(&dir, &plan, Guard::default()).expect_err("broken managed file");
    assert_eq!(err.code(), "Invalid");
    let disk = files_on_disk(&dir);
    assert_eq!(disk.len(), 2, "nothing written: {:?}", disk.keys());
    // Remove it: the dump goes through and leaves the foreign file alone.
    fs::remove_file(dir.join("db/stall/gb-ie.vtx")).expect("rm");
    let rep = dump::write_dir(&dir, &plan, Guard::default()).expect("write");
    assert_eq!(rep.warnings, vec!["db/README.md".to_owned()]);
    assert_eq!(fs::read(dir.join("db/README.md")).expect("read"), b"not ours\n");
    fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_refused() {
    let dir = tmp("symlink");
    let elsewhere = tmp("symlink-target");
    fs::create_dir_all(dir.join("db")).expect("mkdir");
    std::os::unix::fs::symlink(&elsewhere, dir.join("db/stall")).expect("symlink");
    let (items, held, _) = sample();
    let plan = plan_sample(items, held);
    let err = dump::write_dir(&dir, &plan, Guard::default()).expect_err("symlink");
    assert_eq!(err.code(), "Invalid");
    assert!(fs::read_dir(&elsewhere).expect("dir").next().is_none(), "nothing written through the link");
    assert_eq!(dump::load_dir(&dir, None).map(|_| ()).map_err(|e| e.code()), Err("Invalid"));
    // A linked dump root is refused too.
    let link = dir.join("rootlink");
    std::os::unix::fs::symlink(&elsewhere, &link).expect("symlink");
    assert!(dump::write_dir(&link, &plan, Guard::default()).is_err());
    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&elsewhere).ok();
}

#[test]
fn stale_dump_directory_and_interrupted_runs() {
    let dir = tmp("stale");
    let (mut items, held, _) = sample();
    let a = plan_sample(items.clone(), held);
    dump::write_dir(&dir, &a, Guard::default()).expect("a");
    change_weight(&mut items, "s001", 7);
    items.retain(|i| i.id() != "n1");
    let b = plan_sample(items, held);
    // An interrupted run of b: one file of b landed, the note file is still a's.
    fs::write(dir.join("db/stall/gb-ie.vtx"), b.get("db/stall/gb-ie.vtx").expect("b file")).expect("partial");
    fs::write(dir.join("db/stall/.gb-ie.vtx.dump-tmp"), b"leftover").expect("tmp");
    let a2 = a.clone();
    let prev = move || Ok(Some(a2.clone()));
    let guard = Guard {
        marker: Some(a.digest()),
        previous: Some(&prev),
    };
    // Without the previous plan the mix looks edited.
    assert_eq!(
        dump::write_dir(&dir, &b, Guard { marker: Some(a.digest()), previous: None }).map(|_| ()).map_err(|e| e.code()),
        Err("Stale")
    );
    let rep = dump::write_dir(&dir, &b, guard).expect("rerun finishes");
    assert_eq!(rep.deleted, vec!["db/note.vtx".to_owned()]);
    assert!(!dir.join("db/stall/.gb-ie.vtx.dump-tmp").exists(), "own temporary file removed");
    // An edit after the dump (a managed file deleted by hand) is Stale.
    fs::remove_file(dir.join("db/stall/jp.vtx")).expect("rm");
    let b2 = b.clone();
    let prev_b = move || Ok(Some(b2.clone()));
    let (mut items3, _, _) = sample();
    change_weight(&mut items3, "s001", 8);
    let c = plan_sample(items3, held);
    let err = dump::write_dir(&dir, &c, Guard { marker: Some(b.digest()), previous: Some(&prev_b) }).expect_err("stale");
    assert_eq!(err.code(), "Stale");
    assert!(!dir.join("db/stall/jp.vtx").exists(), "a stale dump writes nothing");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_partition_over_the_parser_limit_is_limit_before_writing() {
    let mut n = Nonces(5000);
    let big = "x".repeat(3_900_000);
    let mut items = Vec::new();
    for i in 0..5 {
        let fields: Vec<(&str, Value)> = vec![("a", s(&big)), ("b", s(&big)), ("c", s(&big)), ("d", s(&big))];
        items.push(Item::full(rec(&mut n, "note", &format!("n{i}"), fields)).expect("item"));
    }
    let l = layout();
    let err = dump::plan(items, &DumpOptions::new(&l)).expect_err("over 64 MiB");
    assert_eq!(err.code(), "Limit");
}

#[test]
fn the_strict_loader_names_each_bad_file() {
    let dir = tmp("classify");
    let (items, held, _) = sample();
    let plan = plan_sample(items, held);
    let note = plan.get("db/note.vtx").expect("note").to_vec();
    let text = String::from_utf8(note.clone()).expect("utf8");
    assert_eq!(dump::classify("db/Note.vtx", &note).map(|_| ()), Err(BadReason::Path));
    assert_eq!(dump::classify("db/a/b/c/d.vtx", &note).map(|_| ()), Err(BadReason::Path));
    assert_eq!(dump::classify("db/com1.vtx", &note).map(|_| ()), Err(BadReason::Path));
    assert_eq!(dump::classify("db/other.vtx", &note).map(|_| ()), Err(BadReason::Header));
    let crlf = text.replace('\n', "\r\n");
    assert!(matches!(dump::classify("db/note.vtx", crlf.as_bytes()), Err(BadReason::Syntax { .. })));
    let bom = [b"\xef\xbb\xbf".as_slice(), &note].concat();
    assert!(matches!(dump::classify("db/note.vtx", &bom), Err(BadReason::Syntax { .. })));
    let body = text.split_once("\n\n").expect("blank").1;
    let dup = format!("cretula-text 1 table=note scope=_\n\n{body}\n{body}");
    assert_eq!(dump::classify("db/note.vtx", dup.as_bytes()).map(|_| ()), Err(BadReason::DuplicateId));
    // A forged unattributed header: right shape, random nonces.
    let forged = Session::unattributed(vec![("note".into(), "n1".into())], Vec::new(), STARTED).expect("synthetic");
    let good = forged.unattributed_record().expect("record");
    let mut bad = good.clone();
    bad.fields[0].nonce = [7; 16];
    let path = format!("db/_sessions/2025-11/{}.vtx", &good.id[..12]);
    let file = |r: &Record| {
        let d = cretula::vtx::Dump {
            table: "_sessions".into(),
            scope: "2025-11".into(),
            records: vec![cretula::vtx::Record::Live {
                id: r.id.clone(),
                fields: r.fields.clone(),
            }],
        };
        cretula::vtx::write(&d).expect("write")
    };
    assert!(dump::classify(&path, file(&good).as_bytes()).is_ok());
    assert!(matches!(dump::classify(&path, file(&bad).as_bytes()), Err(BadReason::ForgedHeader { .. })));
    // A system record whose id is not its content id.
    let mut wrong = header("bob", STARTED).to_record(&mut || Ok([3; 16])).expect("rec");
    wrong.id = "0".repeat(64);
    let path = format!("db/_sessions/2025-11/{}.vtx", &wrong.id[..12]);
    assert!(matches!(dump::classify(&path, file(&wrong).as_bytes()), Err(BadReason::SystemRecord { .. })));

    // Duplicates across files: the first path wins, the rest are listed.
    fs::create_dir_all(dir.join("db/stall")).expect("mkdir");
    let gbie = plan.get("db/stall/gb-ie.vtx").expect("gb-ie");
    fs::write(dir.join("db/stall/gb-ie.vtx"), gbie).expect("w");
    let moved = String::from_utf8(gbie.to_vec()).expect("utf8").replace("scope=gb-ie", "scope=aa");
    fs::write(dir.join("db/stall/aa.vtx"), moved).expect("w");
    fs::write(dir.join("db/stall/zz.vtx"), b"garbage\n").expect("w");
    let snap = dump::load_dir(&dir, Some(&layout())).expect("load");
    assert_eq!(snap.bad.len(), 1);
    assert_eq!(snap.bad[0].path, "db/stall/zz.vtx");
    assert!(!snap.duplicates.is_empty());
    assert!(snap.duplicates.iter().all(|d| d.paths == vec!["db/stall/aa.vtx", "db/stall/gb-ie.vtx"]));
    let s001 = &snap.records[&("stall".to_owned(), "s001".to_owned())];
    assert_eq!(s001.path, "db/stall/aa.vtx");
    assert!(snap.warnings.iter().any(|w| w.contains("s001")), "misplaced record warned");
    assert_eq!(snap.check_strict().map_err(|e| e.code()), Err("Invalid"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn year_month_boundaries() {
    assert_eq!(dump::year_month(1), "1970-01");
    assert_eq!(dump::year_month(951_868_800_000), "2000-03"); // 2000-03-01
    assert_eq!(dump::year_month(951_868_799_999), "2000-02");
    assert_eq!(dump::year_month(STARTED), "2025-11");
    assert_eq!(dump::year_month(1_767_225_600_000), "2026-01");
    assert!(dump::is_segment("2026-01") && !dump::is_segment("lpt9") && dump::is_segment("lpt0"));
}

// ---------------------------------------------------------------- store

/// A store whose head commit holds `items` (plus a session header).
fn store_with(items: &[Item], sid: Hash) -> MemBackend {
    store_with_cfg(commit::engine_config([0xE5; 16], Hash::ZERO), items, sid)
}

fn store_with_cfg(cfg: cretula::storage::BackendConfig, items: &[Item], sid: Hash) -> MemBackend {
    let mut b = MemBackend::new(cfg).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
    let mut per: BTreeMap<String, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for it in items {
        match &it.body {
            Body::Full(r) => {
                let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                assert_eq!(h, it.hash);
            }
            Body::Masked(m) => txn
                .put_masked(ObjKind::RECORD, &m.encode().expect("encode"), &it.hash)
                .expect("put masked"),
        }
        per.entry(it.table().to_owned())
            .or_default()
            .push((it.id().as_bytes().to_vec(), it.hash));
    }
    let mut roots = Vec::new();
    for (t, mut e) in per {
        e.sort();
        let up = prolly::build(&e).expect("build");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        roots.push((t, up.root));
    }
    let pairs: Vec<(&str, Hash)> = roots.iter().map(|(t, h)| (t.as_str(), *h)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
    let c = Commit {
        parents: Vec::new(),
        db_root,
        level_roots: Vec::new(),
        time_ms: STARTED,
        session: sid,
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let head = commit::write_commit(&mut *txn, &c).expect("commit");
    txn.commit(head, Durability::Full).expect("publish");
    b
}

fn many(count: usize, regions: usize, n: &mut Nonces) -> Vec<Item> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r = rec(
            n,
            "stall",
            &format!("s{i:07}"),
            vec![
                ("region", s(&format!("r{:03}", i % regions))),
                ("kind", s("stall.snag")),
                ("weight", Value::Int((i % 97) as i64)),
                ("ratio", Value::Num(format!("{}.{}", i % 13, i % 7))),
                ("body", s(&format!("Hang on, the code went to my old phone #{i}."))),
                ("tags", Value::List(vec![s("a"), s("b")])),
            ],
        );
        out.push(Item::full(r).expect("item"));
    }
    out
}

#[test]
fn cold_snapshot_of_10k_dumps_and_records_the_marker() {
    let mut n = Nonces(77);
    let h = header("loader", STARTED);
    let sid = h.id().expect("id");
    let mut items = many(10_000, 50, &mut n);
    items.push(Item::full(sys(&mut n, &h)).expect("header"));
    let mut b = store_with(&items, sid);
    let dir = tmp("cold10k");
    let l = layout();
    let opts = DumpOptions::new(&l);
    let t = Instant::now();
    let rep = dump::dump_store(&mut b, &dir, &opts).expect("dump");
    let first = t.elapsed();
    assert_eq!(rep.written.len(), 51);
    let snap = b.snapshot().expect("snap");
    let m = dump::dumped(&*snap).expect("marker").expect("set");
    assert_eq!(m.commit, snap.head().commit);
    assert_eq!(m.digest, rep.digest);
    drop(snap);
    let t = Instant::now();
    let again = dump::dump_store(&mut b, &dir, &opts).expect("again");
    let second = t.elapsed();
    assert!(again.written.is_empty() && again.deleted.is_empty());
    let loaded = dump::load_dir(&dir, Some(&l)).expect("load");
    loaded.check_strict().expect("strict");
    let got = loaded.items().expect("items");
    let snap = b.snapshot().expect("snap");
    let want = dump::commit_items(&*snap, &snap.head().commit).expect("items");
    assert_eq!(db_root_of(&got), db_root_of(&want));
    println!("dump 10k cold: first {first:?}, unchanged rerun {second:?}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn dump_store_refuses_a_directory_edited_after_the_marker() {
    let mut n = Nonces(99);
    let h = header("loader", STARTED);
    let sid = h.id().expect("id");
    let mut items = many(100, 3, &mut n);
    items.push(Item::full(sys(&mut n, &h)).expect("header"));
    let mut b = store_with(&items, sid);
    let dir = tmp("marker");
    let l = layout();
    dump::dump_store(&mut b, &dir, &DumpOptions::new(&l)).expect("dump");
    let p = dir.join("db/stall/r001.vtx");
    let text = fs::read_to_string(&p).expect("read");
    let edited = text.replace("Hang on", "Hang ON");
    assert_ne!(edited, text);
    fs::write(&p, &edited).expect("edit");
    // Still canonical text but not what the store dumped: Stale, untouched.
    assert!(dump::classify("db/stall/r001.vtx", edited.as_bytes()).is_ok());
    let err = dump::dump_store(&mut b, &dir, &DumpOptions::new(&l)).expect_err("stale");
    assert_eq!(err.code(), "Stale");
    assert_eq!(fs::read_to_string(&p).expect("read"), edited);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn engine_config_registers_the_marker_table() {
    let cfg = commit::engine_config([1; 16], Hash::ZERO);
    assert!(cfg.upper.contains(&dump::DUMP_UPPER));
    cfg.validate().expect("valid config");
    let hist = cretula::history::engine_config([1; 16], Hash::ZERO);
    assert_eq!(hist.upper.iter().filter(|t| t.id == dump::DUMP_UPPER_ID).count(), 1);
}

#[test]
fn dump_store_without_the_marker_table_touches_no_file() {
    let mut n = Nonces(123);
    let h = header("loader", STARTED);
    let sid = h.id().expect("id");
    let mut items = many(50, 2, &mut n);
    items.push(Item::full(sys(&mut n, &h)).expect("header"));
    let mut cfg = commit::engine_config([0xE6; 16], Hash::ZERO);
    cfg.upper.retain(|t| t.id != dump::DUMP_UPPER_ID);
    let mut b = store_with_cfg(cfg, &items, sid);
    let dir = tmp("unregistered");
    fs::create_dir_all(dir.join("db/stall")).expect("mkdir");
    fs::write(dir.join("db/stall/old.vtx"), b"cretula-text 1 table=stall scope=old\n").expect("old");
    fs::write(dir.join("db/stall/.r000.vtx.dump-tmp"), b"leftover").expect("tmp");
    let before = files_on_disk(&dir);
    let l = layout();
    let err = dump::dump_store(&mut b, &dir, &DumpOptions::new(&l)).expect_err("unregistered");
    assert_eq!(err.code(), "Invalid", "{err}");
    assert_eq!(files_on_disk(&dir), before, "no file written, deleted, or cleaned");
    let snap = b.snapshot().expect("snap");
    assert_eq!(dump::dumped(&*snap).expect("marker"), None);
    drop(snap);
    // The same store with the table registered dumps normally.
    let mut b = store_with(&items, sid);
    let rep = dump::dump_store(&mut b, &dir, &DumpOptions::new(&l)).expect("registered");
    assert_eq!(rep.deleted, vec!["db/stall/old.vtx".to_owned()]);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_emptied_directory_is_stale_even_when_the_plans_share_no_path() {
    let dir = tmp("disjoint");
    let mut n = Nonces(321);
    let one = |n: &mut Nonces, region: &str| {
        let r = rec(n, "stall", "s1", vec![("region", s(region))]);
        dump::plan(vec![Item::full(r).expect("item")], &DumpOptions::new(&layout())).expect("plan")
    };
    let prev = one(&mut n, "aa");
    let new = one(&mut n, "bb");
    assert_eq!(prev.files().map(|(p, _)| p).collect::<Vec<_>>(), vec!["db/stall/aa.vtx"]);
    assert_eq!(new.files().map(|(p, _)| p).collect::<Vec<_>>(), vec!["db/stall/bb.vtx"]);
    let p2 = prev.clone();
    let rebuild = move || Ok(Some(p2.clone()));
    let guard = Guard {
        marker: Some(prev.digest()),
        previous: Some(&rebuild),
    };
    let err = dump::write_dir(&dir, &new, guard).expect_err("emptied directory");
    assert_eq!(err.code(), "Stale");
    assert!(files_on_disk(&dir).is_empty(), "a stale dump writes nothing");
    // An interrupted run that wrote bb before deleting aa still finishes.
    fs::create_dir_all(dir.join("db/stall")).expect("mkdir");
    fs::write(dir.join("db/stall/aa.vtx"), prev.get("db/stall/aa.vtx").expect("aa")).expect("aa");
    fs::write(dir.join("db/stall/bb.vtx"), new.get("db/stall/bb.vtx").expect("bb")).expect("bb");
    let rep = dump::write_dir(&dir, &new, guard).expect("interrupted run");
    assert_eq!(rep.deleted, vec!["db/stall/aa.vtx".to_owned()]);
    fs::remove_dir_all(&dir).ok();
}

fn adopt_file(r: &Record) -> (String, Vec<u8>) {
    let d = cretula::vtx::Dump {
        table: "_adopts".into(),
        scope: r.id[..2].to_owned(),
        records: vec![cretula::vtx::Record::Live {
            id: r.id.clone(),
            fields: r.fields.clone(),
        }],
    };
    (
        format!("db/_adopts/{}/{}.vtx", &r.id[..2], &r.id[..12]),
        cretula::vtx::write(&d).expect("write").into_bytes(),
    )
}

#[test]
fn malformed_or_forged_adoptions_are_bad_files() {
    use cretula::systables::{Adopt, AdoptKind};
    let mut n = Nonces(555);
    let s1 = header("a", STARTED).id().expect("id");
    let s2 = header("b", STARTED).id().expect("id");
    let adopt = Adopt {
        from: s1,
        kind: AdoptKind::Write,
        table: "stall".into(),
        id: "s001".into(),
        field: Some("weight".into()),
        to: s2,
        by: s2,
        reason: None,
        supersedes: None,
    };
    let good = sys(&mut n, &adopt);
    let (path, bytes) = adopt_file(&good);
    assert!(dump::classify(&path, &bytes).is_ok());
    // It dumps to its id-scoped path.
    let plan = dump::plan(vec![Item::full(good.clone()).expect("item")], &DumpOptions::new(&layout())).expect("plan");
    assert_eq!(plan.files().map(|(p, _)| p.to_owned()).collect::<Vec<_>>(), vec![path.clone()]);

    // Forged: content that does not hash to its id.
    let mut forged = good.clone();
    forged.fields.iter_mut().find(|f| f.name == "to").expect("to").value = Value::Bytes(s1.0.to_vec());
    let (fp, fb) = adopt_file(&forged);
    assert!(matches!(dump::classify(&fp, &fb), Err(BadReason::SystemRecord { .. })));
    // Malformed: a write adoption with a reason, id recomputed from nothing.
    let mut malformed = good.clone();
    malformed.fields.iter_mut().find(|f| f.name == "reason").expect("reason").value = s("why");
    let (mp, mb) = adopt_file(&malformed);
    assert!(matches!(dump::classify(&mp, &mb), Err(BadReason::SystemRecord { .. })));
    // Malformed: a field missing.
    let mut short = good.clone();
    short.fields.retain(|f| f.name != "supersedes");
    let (sp, sb) = adopt_file(&short);
    assert!(matches!(dump::classify(&sp, &sb), Err(BadReason::SystemRecord { .. })));

    // load_dir drops the forged file and keeps the good one.
    let dir = tmp("adopts");
    let alt = format!("db/_adopts/{}/ffffffffffff.vtx", &good.id[..2]);
    assert_eq!(fp, path);
    for (p, b) in [(&path, &bytes), (&alt, &fb)] {
        let full = dir.join(p);
        fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
        fs::write(full, b).expect("write");
    }
    let snap = dump::load_dir(&dir, Some(&layout())).expect("load");
    assert_eq!(snap.bad.iter().map(|b| b.path.as_str()).collect::<Vec<_>>(), vec![alt.as_str()]);
    assert!(matches!(snap.bad[0].reason, BadReason::SystemRecord { .. }));
    assert!(snap.records.contains_key(&("_adopts".to_owned(), good.id.clone())));
    assert!(snap.duplicates.is_empty());
    assert_eq!(snap.check_strict().map_err(|e| e.code()), Err("Invalid"));
    fs::remove_dir_all(&dir).ok();
}

/// 100k records: plan from memory, a full dump into a new directory, a
/// rerun where 1% changed, and a cold dump from a store snapshot. Run with
/// `--release -- --ignored --nocapture`.
#[test]
#[ignore = "timing run"]
fn dump_100k_timing() {
    let mut n = Nonces(1);
    let h = header("loader", STARTED);
    let sid = h.id().expect("id");
    let mut items = many(100_000, 200, &mut n);
    items.push(Item::full(sys(&mut n, &h)).expect("header"));
    let l = layout();
    let opts = DumpOptions::new(&l);
    for round in 0..3 {
        let dir = tmp(&format!("t100k-{round}"));
        let t = Instant::now();
        let plan = dump::plan(items.clone(), &opts).expect("plan");
        let t_plan = t.elapsed();
        let t = Instant::now();
        let rep = dump::write_dir(&dir, &plan, Guard::default()).expect("write");
        let t_write = t.elapsed();
        let bytes: usize = plan.files().map(|(_, b)| b.len()).sum();
        let mut changed = items.clone();
        for i in (0..100_000).step_by(100) {
            change_weight(&mut changed, &format!("s{i:07}"), 1000);
        }
        let t = Instant::now();
        let plan2 = dump::plan(changed, &opts).expect("plan2");
        let t_plan2 = t.elapsed();
        let t = Instant::now();
        let rep2 = dump::write_dir(&dir, &plan2, Guard { marker: Some(plan.digest()), previous: None }).expect("w2");
        let t_write2 = t.elapsed();
        println!(
            "round {round}: files {} bytes {bytes}; full: plan {t_plan:?} write {t_write:?} total {:?}; \
             1% changed: plan {t_plan2:?} write {t_write2:?} total {:?} (written {}, unchanged {})",
            rep.written.len(),
            t_plan + t_write,
            t_plan2 + t_write2,
            rep2.written.len(),
            rep2.unchanged
        );
        fs::remove_dir_all(&dir).ok();
    }
    for round in 0..2 {
        // A fresh store each round: a dump marker makes an empty directory Stale.
        let mut b = store_with(&items, sid);
        let dir = tmp(&format!("s100k-{round}"));
        let snap = b.snapshot().expect("snap");
        let t = Instant::now();
        let got = dump::commit_items(&*snap, &snap.head().commit).expect("items");
        let t_read = t.elapsed();
        drop(snap);
        drop(got);
        let t = Instant::now();
        let rep = dump::dump_store(&mut b, &dir, &opts).expect("dump");
        let t_all = t.elapsed();
        let t = Instant::now();
        let rep2 = dump::dump_store(&mut b, &dir, &opts).expect("dump");
        let t_again = t.elapsed();
        println!(
            "store round {round}: read+decode {t_read:?}; dump_store new dir {t_all:?} ({} files); unchanged {t_again:?} ({} written)",
            rep.written.len(),
            rep2.written.len()
        );
        fs::remove_dir_all(&dir).ok();
    }
}
