// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline `cretula-verify recomputed` process. No database, Git, or network.
//!
//! Every exact case runs twice, at `i64::MIN` and `i64::MAX`. Exit code,
//! standard output, and standard error must match byte for byte.
//! `build_container` is a test fixture that derives nonces and is used here
//! only to make data.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cretula::ce::Value;
use cretula::digest::Hash;
use cretula::frozen::recomputed::{self, Built, RowIn, TableIn};
use cretula::hash::sha256::sha256;
use cretula::rules::{
    Cmp, Cond, Level, OpenCond, PerRefCond, Policy, parse_path,
};
use cretula::varint;

fn hash_of(label: &str) -> Hash {
    Hash(sha256(label.as_bytes()))
}

fn anchor() -> Hash {
    hash_of("anchor-e6b9-cli")
}

fn bytes_hash(hash: &Hash) -> Value {
    Value::Bytes(hash.0.to_vec())
}

fn row(id: &str, fields: Vec<(&str, Value)>) -> RowIn {
    RowIn {
        id: id.to_owned(),
        fields: fields.into_iter().map(|(n, v)| (n.to_owned(), v)).collect(),
        masked: false,
    }
}

fn table(name: &str, rows: Vec<RowIn>) -> TableIn {
    TableIn { name: name.to_owned(), rows, residual: false }
}

fn policy_bytes(require: Cond) -> Vec<u8> {
    Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(require) },
        ],
        Vec::new(),
        BTreeMap::new(),
    )
    .unwrap_or_else(|err| panic!("policy: {err}"))
    .encode()
}

fn policy_level0() -> Vec<u8> {
    Policy::build(vec![Level { id: 0, name: "D0".into(), require: None }], Vec::new(), BTreeMap::new())
        .unwrap_or_else(|err| panic!("policy: {err}"))
        .encode()
}

fn field_eq(path: &str, value: Value) -> Cond {
    Cond::Field { path: parse_path(path).unwrap_or_else(|err| panic!("{err}")), cmp: Cmp::Eq(value) }
}

fn policy_table(bytes: Vec<u8>) -> TableIn {
    table("_policy", vec![row("p", vec![("policy", Value::Bytes(bytes))])])
}

fn schema_row(table_name: &str, cols: &[&str]) -> RowIn {
    let mut names: Vec<&str> = cols.to_vec();
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let items = names
        .into_iter()
        .map(|name| Value::List(vec![Value::Str(name.to_owned()), Value::Str("raw".into())]))
        .collect();
    row(table_name, vec![("profiles", Value::List(items))])
}

fn actor_row(id: &str, family: &str, role: Option<&str>) -> RowIn {
    row(
        id,
        vec![
            ("keys", Value::List(Vec::new())),
            ("revoked", Value::List(Vec::new())),
            ("family", Value::Str(family.into())),
            ("role", role.map_or(Value::Null, |r| Value::Str(r.into()))),
        ],
    )
}

fn session_row(id: &Hash, actor: &str, touched: &[(&str, &str)]) -> RowIn {
    let touched = Value::List(
        touched
            .iter()
            .map(|(t, i)| Value::List(vec![Value::Str((*t).into()), Value::Str((*i).into())]))
            .collect(),
    );
    row(
        &id.to_hex(),
        vec![
            ("actor", Value::Str(actor.into())),
            ("parent", Value::Null),
            ("kind", Value::Str("human".into())),
            ("grant", Value::Null),
            ("instruction_ref", Value::Str("ref".into())),
            ("instruction_hash", bytes_hash(&hash_of("instruction"))),
            ("tool", Value::Str("tool".into())),
            ("proposal_hash", Value::Null),
            ("scope", Value::Null),
            ("touched", touched),
            ("deletes", Value::List(Vec::new())),
            ("started_ms", Value::Int(1)),
        ],
    )
}

fn version_subject(table_name: &str, id: &str, content: &Hash) -> Value {
    Value::List(vec![
        Value::Str("version".into()),
        Value::Str(table_name.into()),
        Value::Str(id.into()),
        bytes_hash(content),
    ])
}

fn key_subject(ns: &str, key: &str) -> Value {
    Value::List(vec![Value::Str("key".into()), Value::Str(ns.into()), Value::Str(key.into())])
}

fn claim_subject(id: &Hash) -> Value {
    Value::List(vec![Value::Str("claim".into()), bytes_hash(id)])
}

fn claim_row(
    kind: &str,
    subject: Value,
    actor: &str,
    valid_ms: i64,
    mut body: Vec<(&str, Value)>,
    session: &Hash,
) -> RowIn {
    body.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let body = Value::Map(body.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let values = vec![
        Value::Str(kind.into()),
        subject,
        Value::Str(actor.into()),
        Value::Int(valid_ms),
        body,
        bytes_hash(session),
        Value::Null,
    ];
    let id = recomputed::claim_id(&values).unwrap_or_else(|err| panic!("claim id: {err}"));
    let names = ["kind", "subject", "actor", "valid_ms", "body", "session", "supersedes"];
    row(&id.to_hex(), names.into_iter().zip(values).collect())
}

fn claim_id_of(row: &RowIn) -> Hash {
    let digits = row.id.as_bytes();
    assert_eq!(digits.len(), 64, "claim id");
    let value = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("claim id"),
    };
    let mut raw = [0u8; 32];
    for (slot, pair) in raw.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = (value(pair[0]) << 4) | value(pair[1]);
    }
    Hash(raw)
}

fn revert_row(session: &Hash, by: &Hash) -> RowIn {
    row(
        "r1",
        vec![
            ("session", bytes_hash(session)),
            ("by_session", bytes_hash(by)),
            ("reason", Value::Str("undo".into())),
        ],
    )
}

fn adopt_row(table_name: &str, id: &str, to: &Hash) -> RowIn {
    row(
        "a1",
        vec![
            ("from", bytes_hash(&hash_of("from-session"))),
            ("kind", Value::Str("write".into())),
            ("table", Value::Str(table_name.into())),
            ("id", Value::Str(id.into())),
            ("field", Value::Null),
            ("to", bytes_hash(to)),
            ("by", bytes_hash(to)),
            ("reason", Value::Null),
            ("supersedes", Value::Null),
        ],
    )
}

fn batch_row(actor: &str) -> RowIn {
    row(
        "b1",
        vec![
            ("actor", Value::Str(actor.into())),
            ("items", Value::List(Vec::new())),
            ("claims", Value::List(Vec::new())),
            ("sessions", Value::List(Vec::new())),
        ],
    )
}

fn seal_row() -> RowIn {
    row(
        "s1",
        vec![
            ("scope", Value::Str("batch".into())),
            ("root", bytes_hash(&hash_of("seal-root"))),
            ("state", Value::Null),
            ("chain", Value::Str("main".into())),
            ("prev", Value::Null),
            ("seq", Value::Int(1)),
            ("actor", Value::Str("ann".into())),
            ("time_ms", Value::Int(1)),
            ("alg", Value::Str("ed25519".into())),
            ("public_key", Value::Bytes(vec![1])),
            ("signature", Value::Bytes(vec![2])),
        ],
    )
}

fn place_row(fields: Vec<(&str, Value)>) -> RowIn {
    let mut fields = fields;
    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    row("1", fields)
}

fn place_content(fields: &[(&str, Value)]) -> Hash {
    let owned: Vec<(String, Value)> = fields.iter().map(|(n, v)| ((*n).to_owned(), v.clone())).collect();
    recomputed::content_hash("place", "1", &owned).unwrap_or_else(|err| panic!("content: {err}"))
}

fn built(tables: &[TableIn]) -> Built {
    recomputed::build_container(anchor(), tables).unwrap_or_else(|err| panic!("build: {err}"))
}

fn simple_tables() -> Vec<TableIn> {
    vec![
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]
}

fn nine_tables() -> Vec<TableIn> {
    let session = hash_of("sess-ann");
    let other = hash_of("sess-other");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    vec![
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row("ann", "west", Some("maintainer"))]),
        table("_sessions", vec![session_row(&session, "ann", &[])]),
        table(
            "_claims",
            vec![claim_row("note", version_subject("place", "1", &content), "ann", 5, Vec::new(), &session)],
        ),
        table("_reverts", vec![revert_row(&other, &session)]),
        table("_adopts", vec![adopt_row("other", "9", &session)]),
        table("_batches", vec![batch_row("ann")]),
        table("_seals", vec![seal_row()]),
        table("place", vec![place_row(fields)]),
    ]
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn same(&self, other: &Out) -> bool {
        self.code == other.code && self.stdout == other.stdout && self.stderr == other.stderr
    }
}

fn work() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cretula-recomputed-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn args_for(root: &Hash, anchor_id: &Hash, table: &str, id: &str, as_of: &str, file: &Path) -> Vec<String> {
    vec![
        "recomputed".to_owned(),
        "--root".to_owned(),
        root.to_hex(),
        "--anchor".to_owned(),
        anchor_id.to_hex(),
        "--table".to_owned(),
        table.to_owned(),
        "--id".to_owned(),
        id.to_owned(),
        "--as-of-ms".to_owned(),
        as_of.to_owned(),
        file.to_str().unwrap().to_owned(),
    ]
}

fn run_args(dir: &Path, args: &[String]) -> Out {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cretula-verify"));
    cmd.args(args).current_dir(dir);
    let output = cmd.output().unwrap();
    Out {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn run_with(dir: &Path, built: &Built, root: &Hash, anchor_id: &Hash, id: &str, as_of: &str) -> Out {
    let file = write_file(dir, "one.recomputed", &built.bytes);
    run_args(dir, &args_for(root, anchor_id, "place", id, as_of, &file))
}

/// Runs at both extremes. The two runs must be byte for byte the same.
fn at_extremes(dir: &Path, built: &Built) -> Out {
    at_extremes_for(dir, built, "1")
}

fn at_extremes_for(dir: &Path, built: &Built, id: &str) -> Out {
    let low = run_with(dir, built, &built.root, &built.anchor_id, id, &i64::MIN.to_string());
    let high = run_with(dir, built, &built.root, &built.anchor_id, id, &i64::MAX.to_string());
    assert!(
        low.same(&high),
        "as_of_ms changed the output\nlow {} {:?} {:?}\nhigh {} {:?} {:?}",
        low.code,
        low.stdout,
        low.stderr,
        high.code,
        high.stdout,
        high.stderr
    );
    low
}

fn assert_exact(out: &Out, level: u8, name: &str) {
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("verdict exact\n"), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("level {level}\n")), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("name {name}\n")), "{}", out.stdout);
    let why = out.stdout.lines().find_map(|l| l.strip_prefix("why ")).unwrap_or("");
    assert!(!why.is_empty() && why.len() % 2 == 0, "{}", out.stdout);
}

fn assert_refused(out: &Out, reason: &str) {
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("verdict insufficient\n"), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("reason {reason}\n")), "{}", out.stdout);
    assert!(!out.stdout.contains("level "), "{}", out.stdout);
    assert!(!out.stdout.contains("verdict exact"), "{}", out.stdout);
}

#[test]
fn exact_empty_tables() {
    let dir = work();
    let out = at_extremes(&dir, &built(&simple_tables()));
    assert_exact(&out, 1, "D1");
    assert!(out.stdout.contains("input recomputed\n"), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("anchor {}\n", anchor().to_hex())), "{}", out.stdout);
    assert!(!out.stdout.contains(&i64::MIN.to_string()), "{}", out.stdout);
    assert!(!out.stdout.contains(&i64::MAX.to_string()), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exact_all_nine_tables() {
    let dir = work();
    let container = built(&nine_tables());
    eprintln!("e6b_recomputed_cli proof_bytes_nine_tables={}", container.bytes.len());
    assert_exact(&at_extremes(&dir, &container), 1, "D1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exact_with_many_rows_and_other_target() {
    let dir = work();
    let mut rows = Vec::new();
    for i in 0..40 {
        rows.push(row(&format!("row-{i:02}"), vec![("name", Value::Str("ada".into()))]));
    }
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", rows),
    ]);
    assert_exact(&at_extremes_for(&dir, &container, "row-00"), 1, "D1");
    assert_exact(&at_extremes_for(&dir, &container, "row-39"), 1, "D1");
    let absent = at_extremes_for(&dir, &container, "row-40");
    assert_refused(&absent, "target");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn newer_valid_failure_downgrades() {
    let dir = work();
    let session = hash_of("sess-ann");
    let fields = vec![
        ("_refs", Value::Map(vec![("src".into(), Value::List(vec![Value::Str("k".into())]))])),
        ("name", Value::Str("ada".into())),
    ];
    let policy = policy_table(policy_bytes(Cond::PerRef(PerRefCond {
        ns: "src".into(),
        kind: "review".into(),
        result: Value::Str("pass".into()),
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
    })));
    let older = claim_row(
        "review",
        key_subject("src", "k"),
        "ann",
        10,
        vec![("result", Value::Str("pass".into()))],
        &session,
    );
    let newer = claim_row(
        "review",
        key_subject("src", "k"),
        "ann",
        20,
        vec![("result", Value::Str("fail".into()))],
        &session,
    );
    let base = vec![
        policy,
        table("_schema", vec![schema_row("place", &["_refs", "name"])]),
        table("_actors", vec![actor_row("ann", "west", None)]),
        table("place", vec![place_row(fields)]),
    ];
    let mut older_only = base.clone();
    older_only.push(table("_claims", vec![older.clone()]));
    assert_exact(&at_extremes(&dir, &built(&older_only)), 1, "D1");
    let mut both = base;
    both.push(table("_claims", vec![older, newer]));
    assert_exact(&at_extremes(&dir, &built(&both)), 0, "D0");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn close_and_revert_restore() {
    let dir = work();
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let opener = hash_of("sess-ed");
    let closer = hash_of("sess-ann");
    let finding = claim_row(
        "finding",
        version_subject("place", "1", &content),
        "ed",
        10,
        vec![("severity", Value::Str("high".into()))],
        &opener,
    );
    let close = claim_row("close", claim_subject(&claim_id_of(&finding)), "ann", 20, Vec::new(), &closer);
    let policy = policy_table(policy_bytes(Cond::NoOpen(OpenCond {
        open: "finding".into(),
        close: "close".into(),
        close_roles: vec!["maintainer".into()],
        severity_in: vec![Value::Str("high".into())],
    })));
    let actors = table("_actors", vec![actor_row("ed", "east", None), actor_row("ann", "west", Some("maintainer"))]);
    let schema = table("_schema", vec![schema_row("place", &["name"])]);
    let place = table("place", vec![place_row(fields.clone())]);
    let open = built(&[
        policy.clone(),
        schema.clone(),
        actors.clone(),
        place.clone(),
        table("_claims", vec![finding.clone()]),
    ]);
    assert_exact(&at_extremes(&dir, &open), 0, "D0");
    let shut = built(&[policy, schema, actors, place, table("_claims", vec![finding, close])]);
    assert_exact(&at_extremes(&dir, &shut), 1, "D1");

    let bad_session = hash_of("sess-bad");
    let bad = claim_row("bad", version_subject("place", "1", &content), "ann", 10, Vec::new(), &bad_session);
    let policy = policy_table(policy_bytes(Cond::NotClaim { kind: "bad".into() }));
    let schema = table("_schema", vec![schema_row("place", &["name"])]);
    let actors = table("_actors", vec![actor_row("ann", "west", None)]);
    let place = table("place", vec![place_row(fields)]);
    let open = built(&[
        policy.clone(),
        schema.clone(),
        actors.clone(),
        place.clone(),
        table("_claims", vec![bad.clone()]),
    ]);
    assert_exact(&at_extremes(&dir, &open), 0, "D0");
    let reverted = built(&[
        policy,
        schema,
        actors,
        place,
        table("_claims", vec![bad]),
        table("_reverts", vec![revert_row(&bad_session, &hash_of("sess-by"))]),
    ]);
    assert_exact(&at_extremes(&dir, &reverted), 1, "D1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn masked_target_is_unknown() {
    let dir = work();
    let mut place = place_row(vec![("name", Value::Str("ada".into()))]);
    place.masked = true;
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", vec![place]),
    ]);
    let out = at_extremes(&dir, &container);
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("verdict unknown\n"), "{}", out.stdout);
    assert!(!out.stdout.contains("level "), "{}", out.stdout);
    assert!(!out.stdout.contains("verdict exact"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

fn confirm_tables(actor: &str, family: &str, body: Vec<(&str, Value)>) -> Vec<TableIn> {
    let session = hash_of("sess-confirm");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let confirm = claim_row("confirm", version_subject("place", "1", &content), actor, 10, body, &session);
    vec![
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row(actor, family, None)]),
        table("_claims", vec![confirm]),
        table("place", vec![place_row(fields)]),
    ]
}

#[test]
fn timed_confirm_and_automation_without_first_seen_are_refused() {
    let dir = work();
    let timed = built(&confirm_tables("ann", "west", vec![("expires_ms", Value::Int(i64::MAX))]));
    assert_refused(&at_extremes(&dir, &timed), "timed");
    let automation = built(&confirm_tables("automation", "bot", Vec::new()));
    assert_refused(&at_extremes(&dir, &automation), "seen");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_anchor_and_wrong_root_are_refused() {
    let dir = work();
    let container = built(&simple_tables());
    let other = hash_of("other");
    let wrong_anchor = run_with(&dir, &container, &container.root, &other, "1", "0");
    assert_refused(&wrong_anchor, "anchor");
    let wrong_root = run_with(&dir, &container, &other, &container.anchor_id, "1", "0");
    assert_refused(&wrong_root, "signed root");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cut_claims_and_unreadable_reverts_are_not_empty() {
    let dir = work();
    let session = hash_of("sess-bad");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let bad = claim_row("bad", version_subject("place", "1", &content), "ann", 10, Vec::new(), &session);
    let mut tables = vec![
        policy_table(policy_bytes(Cond::NotClaim { kind: "bad".into() })),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row("ann", "west", None)]),
        table("_claims", vec![bad]),
        table("place", vec![place_row(fields)]),
    ];
    assert_exact(&at_extremes(&dir, &built(&tables)), 0, "D0");
    for item in &mut tables {
        if item.name == "_claims" {
            item.residual = true;
        }
    }
    assert_refused(&at_extremes(&dir, &built(&tables)), "claims residual");

    let mut nine = nine_tables();
    for item in &mut nine {
        if item.name == "_reverts" {
            item.rows[0].masked = true;
        }
    }
    assert_refused(&at_extremes(&dir, &built(&nine)), "reverts unreadable");
    for item in &mut nine {
        if item.name == "_reverts" {
            item.residual = true;
            item.rows[0].masked = false;
        }
    }
    assert_refused(&at_extremes(&dir, &built(&nine)), "reverts unreadable");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn each_cut_control_table_refuses() {
    let dir = work();
    for name in recomputed::TABLES {
        let mut tables = nine_tables();
        for item in &mut tables {
            if item.name == name {
                item.residual = true;
            }
        }
        let out = at_extremes(&dir, &built(&tables));
        assert_eq!(out.code, 3, "{name}: {}\n{}", out.stdout, out.stderr);
        assert!(!out.stdout.contains("verdict exact"), "{name} cut still graded: {}", out.stdout);
        assert!(!out.stdout.contains("level "), "{name}: {}", out.stdout);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_materials_never_give_a_lower_grade() {
    let dir = work();
    let pin = Value::List(vec![Value::List(vec![
        Value::Str("up".into()),
        Value::Str("1".into()),
        bytes_hash(&hash_of("pinned")),
    ])]);
    let upstream = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["_pins", "name"])]),
        table("place", vec![place_row(vec![("_pins", pin), ("name", Value::Str("ada".into()))])]),
    ]);
    assert_refused(&at_extremes(&dir, &upstream), "upstream");

    let session = hash_of("sess-ghost");
    let family = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_sessions", vec![session_row(&session, "ghost", &[("place", "1")])]),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]);
    assert_refused(&at_extremes(&dir, &family), "family");

    let schema = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]);
    assert_refused(&at_extremes(&dir, &schema), "schema");

    let policy = built(&[
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]);
    let out = at_extremes(&dir, &policy);
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("verdict exact"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn self_reported_grade_is_ignored() {
    let dir = work();
    let container = built(&[
        policy_table(policy_level0()),
        table("_schema", vec![schema_row("place", &["grade", "name"])]),
        table(
            "place",
            vec![place_row(vec![("grade", Value::Int(9)), ("name", Value::Str("ada".into()))])],
        ),
    ]);
    assert_exact(&at_extremes(&dir, &container), 0, "D0");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bad_frames_exit_two() {
    let dir = work();
    let good = built(&simple_tables());
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut short = good.bytes.clone();
    short.pop();
    cases.push(("truncated", short));
    let mut trailing = good.bytes.clone();
    trailing.push(0);
    cases.push(("trailing", trailing));
    let mut magic = good.bytes.clone();
    magic[0] ^= 1;
    cases.push(("magic", magic));
    let mut version = b"cretula/v1/recomputed\0".to_vec();
    version.push(2);
    version.extend_from_slice(&good.anchor_id.0);
    varint::encode_u64(0, &mut version);
    cases.push(("version", version));
    cases.push(("empty", Vec::new()));
    for (label, bytes) in cases {
        let built = Built { bytes, root: good.root, anchor_id: good.anchor_id };
        let out = run_with(&dir, &built, &built.root, &built.anchor_id, "1", "0");
        assert_eq!(out.code, 2, "{label}: {}\n{}", out.stdout, out.stderr);
        assert!(out.stdout.contains("math fail\n"), "{label}: {}", out.stdout);
        assert!(!out.stdout.contains("verdict"), "{label}: {}", out.stdout);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overlong_container_is_refused_unread() {
    let dir = work();
    let big = dir.join("big.recomputed");
    let handle = fs::File::create(&big).unwrap();
    handle.set_len(recomputed::MAX_CONTAINER_LEN as u64 + 1).unwrap();
    drop(handle);
    let container = built(&simple_tables());
    let out = run_args(&dir, &args_for(&container.root, &container.anchor_id, "place", "1", "0", &big));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("recomputed container exceeds"), "{}", out.stdout);
    assert!(!out.stdout.contains("verdict"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn usage_errors_exit_four_and_never_grade() {
    let dir = work();
    let container = built(&simple_tables());
    let file = write_file(&dir, "one.recomputed", &container.bytes);
    let good = args_for(&container.root, &container.anchor_id, "place", "1", "0", &file);
    let strip = |flag: &str| -> Vec<String> {
        let at = good.iter().position(|s| s == flag).unwrap();
        let mut args = good.clone();
        args.drain(at..at + 2);
        args
    };
    for flag in ["--root", "--anchor", "--table", "--id"] {
        let out = run_args(&dir, &strip(flag));
        assert_eq!(out.code, 4, "{flag}: {}\n{}", out.stdout, out.stderr);
        assert!(out.stdout.is_empty(), "{flag}: {}", out.stdout);
    }
    let mut no_file = good.clone();
    no_file.pop();
    assert_eq!(run_args(&dir, &no_file).code, 4);
    for extra in ["--state", "--scope", "--role", "--view", "--version", "--level", "--tree"] {
        let mut args = good.clone();
        args.insert(1, extra.to_owned());
        args.insert(2, "x".to_owned());
        let out = run_args(&dir, &args);
        assert_eq!(out.code, 4, "{extra}: {}\n{}", out.stdout, out.stderr);
        assert!(out.stdout.is_empty(), "{extra}: {}", out.stdout);
    }
    let mut bad_time = good.clone();
    let at = bad_time.iter().position(|s| s == "--as-of-ms").unwrap();
    bad_time[at + 1] = "9223372036854775808".to_owned();
    assert_eq!(run_args(&dir, &bad_time).code, 4);
    let mut bad_hex = good.clone();
    let at = bad_hex.iter().position(|s| s == "--root").unwrap();
    bad_hex[at + 1] = container.root.to_hex().to_uppercase();
    assert_eq!(run_args(&dir, &bad_hex).code, 4);
    let missing = dir.join("absent.recomputed");
    let out = run_args(&dir, &args_for(&container.root, &container.anchor_id, "place", "1", "0", &missing));
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn control_table_or_empty_target_is_not_a_business_record() {
    let dir = work();
    let container = built(&simple_tables());
    let file = write_file(&dir, "one.recomputed", &container.bytes);
    for (table, id) in [("_policy", "p"), ("place", ""), ("", "1")] {
        let out = run_args(&dir, &args_for(&container.root, &container.anchor_id, table, id, "0", &file));
        assert_ne!(out.code, 0, "{table}/{id}: {}", out.stdout);
        assert!(!out.stdout.contains("verdict exact"), "{table}/{id}: {}", out.stdout);
    }
    let zero = run_args(&dir, &args_for(&Hash::ZERO, &container.anchor_id, "place", "1", "0", &file));
    assert_ne!(zero.code, 0, "{}", zero.stdout);
    let zero = run_args(&dir, &args_for(&container.root, &Hash::ZERO, "place", "1", "0", &file));
    assert_ne!(zero.code, 0, "{}", zero.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn process_does_not_invoke_git_or_write_a_database() {
    use std::os::unix::fs::PermissionsExt;
    let dir = work();
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = dir.join("invoked");
    for name in ["git", "ssh", "curl", "nc"] {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\necho {name} >> '{}'\nexit 99\n", marker.display())).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    let container = built(&nine_tables());
    let file = write_file(&dir, "one.recomputed", &container.bytes);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cretula-verify"));
    cmd.args(args_for(&container.root, &container.anchor_id, "place", "1", "0", &file))
        .current_dir(&dir)
        .env("PATH", &bin)
        .env("GIT_DIR", &dir)
        .env("GIT_EXEC_PATH", &bin);
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(!marker.exists(), "tool invoked {}", fs::read_to_string(&marker).unwrap_or_default());
    let names: std::collections::BTreeSet<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|ent| ent.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let expected: std::collections::BTreeSet<String> = ["bin", "one.recomputed"].into_iter().map(str::to_owned).collect();
    assert_eq!(names, expected);
    let _ = fs::remove_dir_all(&dir);
}

/// Records the container size and the peak resident set of one process run.
/// Prints with `--nocapture`; nothing here gates the grade.
#[cfg(unix)]
#[test]
fn records_proof_bytes_and_peak_rss() {
    let dir = work();
    let mut rows = Vec::new();
    for i in 0..3000 {
        rows.push(row(&format!("row-{i:04}"), vec![("name", Value::Str("ada".into()))]));
    }
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", rows),
    ]);
    let file = write_file(&dir, "big.recomputed", &container.bytes);
    eprintln!("e6b_recomputed_cli proof_bytes_3000_rows={}", container.bytes.len());
    let timer = Path::new("/usr/bin/time");
    if !timer.exists() {
        eprintln!("e6b_recomputed_cli peak_rss=not measured (no /usr/bin/time)");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let flag = if cfg!(target_os = "macos") { "-l" } else { "-v" };
    let output = Command::new(timer)
        .arg(flag)
        .arg(env!("CARGO_BIN_EXE_cretula-verify"))
        .args(args_for(&container.root, &container.anchor_id, "place", "row-1500", "0", &file))
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stderr.lines().filter(|l| l.to_ascii_lowercase().contains("maximum resident set size")) {
        eprintln!("e6b_recomputed_cli peak_rss {}", line.trim());
    }
    let _ = fs::remove_dir_all(&dir);
}
