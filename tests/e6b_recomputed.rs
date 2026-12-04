// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! offline recompute from a bounded container. No store, no Git, no network.
//!
//! Exact grades are compared at `i64::MIN` and `i64::MAX`. The bytes must match.

use std::collections::{BTreeMap, BTreeSet};

use cretula::ce::Value;
use cretula::hash::sha256::sha256;
use cretula::rules::{
    grade, parse_path, ActorFamily, ClaimFact, ClaimsView, Cmp, Cond, Level, OpenCond, Outcome, PerRefCond, Policy,
    RecordView, Slot, Target, UpstreamView, View, Writers,
};
use cretula::varint;
use cretula::Error;
use cretula::Hash;
use cretula::frozen::recomputed::{self, Built, RowIn, TableIn, Verdict};

fn hash_of(label: &str) -> Hash {
    Hash(sha256(label.as_bytes()))
}

fn anchor() -> Hash {
    hash_of("anchor-e6b9")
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
    supersedes: Option<&Hash>,
) -> RowIn {
    body.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let body = Value::Map(body.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let supersedes = supersedes.map_or(Value::Null, bytes_hash);
    let values = vec![
        Value::Str(kind.into()),
        subject,
        Value::Str(actor.into()),
        Value::Int(valid_ms),
        body,
        bytes_hash(session),
        supersedes,
    ];
    let id = recomputed::claim_id(&values).unwrap_or_else(|err| panic!("claim id: {err}"));
    let names = ["kind", "subject", "actor", "valid_ms", "body", "session", "supersedes"];
    row(&id.to_hex(), names.into_iter().zip(values).collect())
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

fn run(built: &Built, as_of_ms: i64) -> Verdict {
    recomputed::recompute(&recomputed::Input {
        container: &built.bytes,
        signed_root: &built.root,
        anchor_id: &built.anchor_id,
        table: "place",
        id: "1",
        as_of_ms,
    })
    .unwrap_or_else(|err| panic!("recompute: {err}"))
}

fn at_extremes(built: &Built) -> Verdict {
    let low = run(built, i64::MIN);
    let high = run(built, i64::MAX);
    assert_eq!(low.encode(), high.encode(), "as_of_ms changed the output bytes");
    low
}

fn assert_exact(verdict: &Verdict, level: u8, name: &str) {
    match verdict {
        Verdict::Exact { level: got, name: got_name, why } => {
            assert_eq!(*got, level, "level");
            assert_eq!(got_name, name, "name");
            assert!(!why.is_empty(), "why");
        }
        other => panic!("expected exact {level} {name}, got {other:?}"),
    }
}

fn assert_insufficient(verdict: &Verdict, reason: &str) {
    match verdict {
        Verdict::Insufficient(got) => assert_eq!(*got, reason),
        other => panic!("expected insufficient {reason}, got {other:?}"),
    }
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
            vec![claim_row("note", version_subject("place", "1", &content), "ann", 5, Vec::new(), &session, None)],
        ),
        table("_reverts", vec![revert_row(&other, &session)]),
        table("_adopts", vec![adopt_row("other", "9", &session)]),
        table("_batches", vec![batch_row("ann")]),
        table("_seals", vec![seal_row()]),
        table("place", vec![place_row(fields)]),
    ]
}

struct StandIn {
    fields: Vec<(String, Value)>,
}

impl RecordView for StandIn {
    fn table(&self) -> &str {
        "place"
    }
    fn id(&self) -> &str {
        "1"
    }
    fn content_hash(&self) -> Hash {
        Hash::ZERO
    }
    fn readable(&self) -> bool {
        true
    }
    fn field(&self, name: &str) -> Slot {
        match self.fields.iter().find(|(n, _)| n == name) {
            Some((_, value)) => Slot::Value(value.clone()),
            None => Slot::Missing,
        }
    }
}

struct NoClaims;

impl ClaimsView for NoClaims {
    fn load(&self) -> View<Vec<ClaimFact>> {
        View::Ready(Vec::new())
    }
    fn writers(&self, _table: &str, _id: &str) -> View<Writers> {
        View::Ready(Writers::Families(BTreeSet::new()))
    }
    fn family(&self, _actor: &str) -> ActorFamily {
        ActorFamily::Missing
    }
    fn role(&self, _actor: &str) -> Option<String> {
        None
    }
}

struct NoUp;

impl UpstreamView for NoUp {
    fn content_hash(&self, _table: &str, _id: &str) -> Target {
        Target::Absent
    }
}

#[test]
fn exact_empty_tables_match_rules() {
    let tables = simple_tables();
    let container = built(&tables);
    let verdict = at_extremes(&container);
    assert_exact(&verdict, 1, "D1");
    let policy = Policy::decode(&policy_bytes(field_eq("name", Value::Str("ada".into()))))
        .unwrap_or_else(|err| panic!("decode: {err}"));
    let outcome = grade(
        &StandIn { fields: vec![("name".into(), Value::Str("ada".into()))] },
        &NoClaims,
        &NoUp,
        Some(&policy),
    );
    let Verdict::Exact { why, .. } = &verdict else { panic!("exact") };
    assert_eq!(why, &outcome.canon());
    assert!(matches!(outcome, Outcome::Graded(_)));
}

/// Every one of the nine tables reads; the claim row among them keeps the
/// grade from being exact, since no claim signature is judged here.
#[test]
fn all_nine_tables_read_and_a_claim_row_is_insufficient() {
    let container = built(&nine_tables());
    assert!(container.bytes.len() > 100, "container_bytes={}", container.bytes.len());
    assert!(container.bytes.len() <= recomputed::MAX_CONTAINER_LEN);
    assert_eq!(recomputed::MAX_CONTAINER_LEN, 1 << 30);
    eprintln!("e6b_recomputed container_bytes={}", container.bytes.len());
    assert_insufficient(&at_extremes(&container), "claims unsigned");
}

#[test]
fn many_rows_rebuild_the_signed_root() {
    let mut rows = Vec::new();
    for i in 0..40 {
        rows.push(row(&format!("row-{i:02}"), vec![("name", Value::Str("ada".into()))]));
    }
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", rows),
    ]);
    let verdict = recomputed::recompute(&recomputed::Input {
        container: &container.bytes,
        signed_root: &container.root,
        anchor_id: &container.anchor_id,
        table: "place",
        id: "row-00",
        as_of_ms: i64::MIN,
    })
    .unwrap_or_else(|err| panic!("{err}"));
    let again = recomputed::recompute(&recomputed::Input {
        container: &container.bytes,
        signed_root: &container.root,
        anchor_id: &container.anchor_id,
        table: "place",
        id: "row-00",
        as_of_ms: i64::MAX,
    })
    .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(verdict.encode(), again.encode());
    assert_exact(&verdict, 1, "D1");
}

/// Mythos A-9: a claim row would decide this grade (an older pass, a newer
/// fail), and its signature is not judged here, so neither container is
/// exact. The claims are the fixture's seven columns, the form that used to
/// count; the rule does not rest on a column count.
#[test]
fn a_claim_that_would_decide_the_grade_is_insufficient() {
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
        None,
    );
    let newer = claim_row(
        "review",
        key_subject("src", "k"),
        "ann",
        20,
        vec![("result", Value::Str("fail".into()))],
        &session,
        None,
    );
    let base = vec![
        policy,
        table("_schema", vec![schema_row("place", &["_refs", "name"])]),
        table("_actors", vec![actor_row("ann", "west", None)]),
        table("place", vec![place_row(fields)]),
    ];
    let mut older_only = base.clone();
    older_only.push(table("_claims", vec![older.clone()]));
    assert_insufficient(&at_extremes(&built(&older_only)), "claims unsigned");
    let mut both = base;
    both.push(table("_claims", vec![older, newer]));
    assert_insufficient(&at_extremes(&built(&both)), "claims unsigned");
}

/// An open finding and its close are both claims: insufficient either way.
#[test]
fn an_open_or_closed_finding_is_insufficient() {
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
        None,
    );
    let finding_id = hash_of_claim(&finding);
    let close = claim_row("close", claim_subject(&finding_id), "ann", 20, Vec::new(), &closer, None);
    let policy = policy_table(policy_bytes(Cond::NoOpen(OpenCond {
        open: "finding".into(),
        close: "close".into(),
        close_roles: vec!["maintainer".into()],
        severity_in: vec![Value::Str("high".into())],
    })));
    let actors = table(
        "_actors",
        vec![actor_row("ed", "east", None), actor_row("ann", "west", Some("maintainer"))],
    );
    let schema = table("_schema", vec![schema_row("place", &["name"])]);
    let place = table("place", vec![place_row(fields)]);
    let open = built(&[policy.clone(), schema.clone(), actors.clone(), place.clone(), table("_claims", vec![finding.clone()])]);
    assert_insufficient(&at_extremes(&open), "claims unsigned");
    let shut = built(&[policy, schema, actors, place, table("_claims", vec![finding, close])]);
    assert_insufficient(&at_extremes(&shut), "claims unsigned");
}

fn hash_of_claim(row: &RowIn) -> Hash {
    let mut raw = [0u8; 32];
    let digits = row.id.as_bytes();
    assert_eq!(digits.len(), 64);
    let value = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("claim id"),
    };
    for (slot, pair) in raw.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = (value(pair[0]) << 4) | value(pair[1]);
    }
    Hash(raw)
}

/// A reverted claim row is still a claim row: insufficient either way.
#[test]
fn a_reverted_claim_is_still_insufficient() {
    let session = hash_of("sess-bad");
    let by = hash_of("sess-by");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let bad = claim_row("bad", version_subject("place", "1", &content), "ann", 10, Vec::new(), &session, None);
    let policy = policy_table(policy_bytes(Cond::NotClaim { kind: "bad".into() }));
    let schema = table("_schema", vec![schema_row("place", &["name"])]);
    let actors = table("_actors", vec![actor_row("ann", "west", None)]);
    let place = table("place", vec![place_row(fields)]);
    let open = built(&[policy.clone(), schema.clone(), actors.clone(), place.clone(), table("_claims", vec![bad.clone()])]);
    assert_insufficient(&at_extremes(&open), "claims unsigned");
    let shut = built(&[
        policy,
        schema,
        actors,
        place,
        table("_claims", vec![bad]),
        table("_reverts", vec![revert_row(&session, &by)]),
    ]);
    assert_insufficient(&at_extremes(&shut), "claims unsigned");
}

#[test]
fn masked_target_is_unknown() {
    let mut place = place_row(vec![("name", Value::Str("ada".into()))]);
    place.masked = true;
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("place", vec![place]),
    ]);
    let verdict = at_extremes(&container);
    assert_eq!(verdict, Verdict::Unknown);
    assert_eq!(verdict.encode(), vec![3]);
}

#[test]
fn timed_confirm_is_insufficient() {
    let session = hash_of("sess-ann");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let confirm = claim_row(
        "confirm",
        version_subject("place", "1", &content),
        "ann",
        10,
        vec![("expires_ms", Value::Int(i64::MAX))],
        &session,
        None,
    );
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row("ann", "west", None)]),
        table("_claims", vec![confirm]),
        table("place", vec![place_row(fields)]),
    ]);
    assert_insufficient(&run(&container, i64::MIN), "timed");
    assert_insufficient(&run(&container, i64::MAX), "timed");
    assert_eq!(run(&container, i64::MIN).encode(), run(&container, i64::MAX).encode());
}

#[test]
fn automation_missing_seen_is_insufficient() {
    let session = hash_of("sess-bot");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let confirm = claim_row(
        "confirm",
        version_subject("place", "1", &content),
        "automation",
        10,
        Vec::new(),
        &session,
        None,
    );
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row("automation", "bot", None)]),
        table("_claims", vec![confirm]),
        table("place", vec![place_row(fields)]),
    ]);
    assert_insufficient(&run(&container, i64::MIN), "seen");
    assert_insufficient(&run(&container, i64::MAX), "seen");
}

#[test]
fn wrong_anchor_and_root() {
    let container = built(&simple_tables());
    let wrong_anchor = hash_of("other-anchor");
    let anchored = recomputed::recompute(&recomputed::Input {
        container: &container.bytes,
        signed_root: &container.root,
        anchor_id: &wrong_anchor,
        table: "place",
        id: "1",
        as_of_ms: i64::MIN,
    })
    .unwrap_or_else(|err| panic!("{err}"));
    assert_insufficient(&anchored, "anchor");
    let wrong_root = hash_of("other-root");
    let rooted = recomputed::recompute(&recomputed::Input {
        container: &container.bytes,
        signed_root: &wrong_root,
        anchor_id: &container.anchor_id,
        table: "place",
        id: "1",
        as_of_ms: i64::MAX,
    })
    .unwrap_or_else(|err| panic!("{err}"));
    assert_insufficient(&rooted, "signed root");
}

#[test]
fn cut_claims_is_not_empty() {
    let session = hash_of("sess-bad");
    let fields = vec![("name", Value::Str("ada".into()))];
    let content = place_content(&fields);
    let bad = claim_row("bad", version_subject("place", "1", &content), "ann", 10, Vec::new(), &session, None);
    let mut tables = vec![
        policy_table(policy_bytes(Cond::NotClaim { kind: "bad".into() })),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_actors", vec![actor_row("ann", "west", None)]),
        table("_claims", vec![bad]),
        table("place", vec![place_row(fields)]),
    ];
    assert_insufficient(&at_extremes(&built(&tables)), "claims unsigned");
    for item in &mut tables {
        if item.name == "_claims" {
            item.residual = true;
        }
    }
    assert_insufficient(&at_extremes(&built(&tables)), "claims residual");
}

#[test]
fn missing_upstream_is_not_a_grade() {
    let pin = Value::List(vec![Value::List(vec![
        Value::Str("up".into()),
        Value::Str("1".into()),
        bytes_hash(&hash_of("pinned")),
    ])]);
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["_pins", "name"])]),
        table("place", vec![place_row(vec![("_pins", pin), ("name", Value::Str("ada".into()))])]),
    ]);
    assert_insufficient(&at_extremes(&container), "upstream");
}

#[test]
fn missing_family_is_not_a_grade() {
    let session = hash_of("sess-ghost");
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("_schema", vec![schema_row("place", &["name"])]),
        table("_sessions", vec![session_row(&session, "ghost", &[("place", "1")])]),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]);
    assert_insufficient(&at_extremes(&container), "family");
}

#[test]
fn unreadable_reverts_are_not_empty() {
    let mut tables = nine_tables();
    for item in &mut tables {
        if item.name == "_reverts" {
            item.rows[0].masked = true;
        }
    }
    assert_insufficient(&at_extremes(&built(&tables)), "reverts unreadable");
    for item in &mut tables {
        if item.name == "_reverts" {
            item.residual = true;
            item.rows[0].masked = false;
        }
    }
    assert_insufficient(&at_extremes(&built(&tables)), "reverts unreadable");
}

#[test]
fn missing_schema_is_not_a_lower_grade() {
    let container = built(&[
        policy_table(policy_bytes(field_eq("name", Value::Str("ada".into())))),
        table("place", vec![place_row(vec![("name", Value::Str("ada".into()))])]),
    ]);
    let verdict = at_extremes(&container);
    assert_insufficient(&verdict, "schema");
    assert!(!matches!(verdict, Verdict::Exact { .. }));
}

#[test]
fn self_reported_grade_is_ignored() {
    let container = built(&[
        policy_table(policy_level0()),
        table("_schema", vec![schema_row("place", &["grade", "name"])]),
        table(
            "place",
            vec![place_row(vec![("grade", Value::Int(9)), ("name", Value::Str("ada".into()))])],
        ),
    ]);
    assert_exact(&at_extremes(&container), 0, "D0");
}

#[test]
fn each_cut_control_table_refuses() {
    for name in recomputed::TABLES {
        let mut tables = nine_tables();
        for item in &mut tables {
            if item.name == name {
                item.residual = true;
            }
        }
        let verdict = at_extremes(&built(&tables));
        assert!(!matches!(verdict, Verdict::Exact { .. }), "{name} cut still graded: {verdict:?}");
    }
}

#[test]
fn container_bounds_and_frame() {
    let good = built(&simple_tables());
    let mut long = b"cretula/v1/recomputed\0".to_vec();
    long.push(1);
    long.extend_from_slice(&anchor().0);
    varint::encode_u64((1u64 << 30) + 1, &mut long);
    let err = recomputed::recompute(&recomputed::Input {
        container: &long,
        signed_root: &good.root,
        anchor_id: &good.anchor_id,
        table: "place",
        id: "1",
        as_of_ms: 0,
    })
    .unwrap_err();
    assert!(matches!(err, Error::Limit { max: m, .. } if m == recomputed::MAX_CONTAINER_LEN as u64));

    let mut version = b"cretula/v1/recomputed\0".to_vec();
    version.push(2);
    version.extend_from_slice(&anchor().0);
    varint::encode_u64(0, &mut version);
    let err = recomputed::recompute(&recomputed::Input {
        container: &version,
        signed_root: &good.root,
        anchor_id: &good.anchor_id,
        table: "place",
        id: "1",
        as_of_ms: 0,
    })
    .unwrap_err();
    assert!(matches!(err, Error::Unsupported { .. }));

    let mut trailing = good.bytes.clone();
    trailing.push(0);
    let err = recomputed::recompute(&recomputed::Input {
        container: &trailing,
        signed_root: &good.root,
        anchor_id: &good.anchor_id,
        table: "place",
        id: "1",
        as_of_ms: 1,
    })
    .unwrap_err();
    assert!(matches!(err, Error::Invalid { .. }), "{err:?}");

    let err = recomputed::build_container(Hash::ZERO, &simple_tables()).unwrap_err();
    assert!(matches!(err, Error::Invalid { .. }));
}
