// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Initial `_guard` data and the grading policy.
//!
//! `control` already decodes an absent `limits`, `recycle`, `retention`, or
//! `detectors` row as a default. This module names the default numbers once
//! (30 days, 256 MiB, 4 GiB, 2 GiB warning, 16 MiB emergency allowance),
//! builds the rows that write them down, and builds the D0 to D4 ladder with
//! the `human`, `retired`, and `stale` flags. The rows decode, effective, to
//! the same [`GuardConfig`] as a store that has none of them, so writing them
//! changes no verdict.
//!
//! The signed step adds `groups`, `protected`, and `inv-kw-lang-floor`. Those three
//! are named here and are not part of [`initial_guard_rows`]: an old store
//! and a new store that has not taken the signed step still share one
//! effective view. `lexicon` is not in this set. Nothing here reads a
//! clock, a file size, the environment, or a pack file.

use super::invariant::{Rule, RuleKind, Strength};
use super::{DetectorsRow, GUARD_TABLE, GuardRow, LimitsRow, RecycleRow, RetentionRow};
use crate::ce::Value;
use crate::error::Result;
use crate::record::{Field, Nonce, Record};
use crate::rules::{Bound, ClaimCond, Cmp, Cond, Level, OpenCond, PerRefCond, Policy, PolicyFault, parse_path};

/// `recycle.min_age_days`: the guarantee window in days.
pub const MIN_AGE_DAYS: i64 = 30;
/// `recycle.min_bytes`: the guarantee window in pruned bytes.
pub const MIN_BYTES: i64 = 256 << 20;
/// `limits.max_file_bytes`: the normal write limit.
pub const MAX_FILE_BYTES: i64 = 4 << 30;
/// `limits.warn_file_bytes`: reports warn from this size.
pub const WARN_FILE_BYTES: i64 = 2 << 30;
/// `limits.reserve_percent`: the remedy reserve above the limit.
pub const RESERVE_PERCENT: i64 = 10;
/// `limits.emergency_bytes`: the part of the reserve only `suspend` and
/// `freeze` may use.
pub const EMERGENCY_BYTES: i64 = 16 << 20;

/// Level names, D0 to D4, as the policy ids `0..=4`.
pub const LEVEL_NAMES: [&str; 5] = ["D0", "D1", "D2", "D3", "D4"];
/// Flag `human`: a `human_confirm` claim bound to the content (H).
pub const FLAG_HUMAN: &str = "human";
/// Flag `retired`: the record's `retired` field is set (X).
pub const FLAG_RETIRED: &str = "retired";
/// Flag `stale`: a pinned upstream moved.
pub const FLAG_STALE: &str = "stale";
/// Const the D3 `check` claims must carry as their spec.
pub const CONST_CHECKER_SPEC: &str = "checker_spec";
/// Const the D4 `sim_result` claims must carry as their spec.
pub const CONST_SIM_SPEC: &str = "sim_spec";
/// `_policy` row id for the grading policy (engine v1 does not enforce; provided for wiring).
pub const POLICY_ROW_ID: &str = "grade";
/// Default export limit for `PACKS_RULES`, in bytes (strictly greater than counts as exceeded).
pub const PACKS_RULES_EXPORT_LIMIT_BYTES: u64 = 50_000;
/// Rule id of the language floor. The `_guard` row id is `inv-` plus this.
pub const KW_LANG_FLOOR_ID: &str = "kw-lang-floor";
/// `_guard` row id of [`kw_lang_floor_row`].
pub const KW_LANG_FLOOR_ROW: &str = "inv-kw-lang-floor";
/// Synthetic `scam_kw` rows in the load probe: the pack's word count.
pub const KW_SYNTH_WORDS: usize = 3_304;
/// Synthetic languages in the load probe: the pack's language count.
pub const KW_SYNTH_LANGUAGES: usize = 80;
/// Language codes that are dimension values, one required group each.
///
/// Pack projection, base keyword languages first, then `keywords.json`
/// languages not already listed, dropping `zh-TW` and `zh-CN` (they are
/// [`KW_NULL_LANGS`] and share the `[Null]` group). Sorted by the caller
/// into CE order when the rule is built. The engine does not read the pack.
pub const KW_LANG_CODES: [&str; 78] = [
    "af", "am", "ar", "az", "be", "bg", "bn", "ca", "cs", "da", "de", "el", "en", "es", "et", "eu", "fa", "fi", "fr",
    "gl", "gu", "he", "hi", "hr", "ht", "hu", "hy", "id", "is", "it", "ja", "jv", "ka", "kn", "ko", "la", "lb", "lo",
    "lt", "lv", "mg", "mk", "ml", "mn", "mr", "ms", "my", "nb", "ne", "nl", "nn", "or", "pa", "pl", "ps", "pt", "ro",
    "ru", "sd", "si", "sk", "sl", "sq", "sr", "sv", "sw", "ta", "te", "th", "tl", "tr", "uk", "ur", "vi", "ceb", "fil",
    "kok", "mai",
];
/// Language codes that project to `Null` and share one required group.
pub const KW_NULL_LANGS: [&str; 2] = ["zh-TW", "zh-CN"];

const _: () = assert!(KW_LANG_CODES.len() + KW_NULL_LANGS.len() == KW_SYNTH_LANGUAGES);

/// The `limits` row of the initial `_guard`.
#[must_use]
pub fn limits_row() -> LimitsRow {
    LimitsRow {
        emergency_bytes: EMERGENCY_BYTES,
        max_file_bytes: MAX_FILE_BYTES,
        reserve_percent: RESERVE_PERCENT,
        warn_file_bytes: WARN_FILE_BYTES,
    }
}

/// The `recycle` row of the initial `_guard`.
#[must_use]
pub fn recycle_row() -> RecycleRow {
    RecycleRow {
        min_age_days: MIN_AGE_DAYS,
        min_bytes: MIN_BYTES,
    }
}

/// The `retention` row of the initial `_guard`: keep every commit, the only
/// policy of version 1.
#[must_use]
pub fn retention_row() -> RetentionRow {
    RetentionRow {
        keep_last: None,
        keep_sealed: true,
        keep_since: None,
        keep_tags: true,
    }
}

/// The `detectors` row of the initial `_guard`: the engine's thresholds,
/// no detector off.
#[must_use]
pub fn detectors_row() -> DetectorsRow {
    DetectorsRow::default()
}

/// The rows of the initial `_guard`, ascending by id.
#[must_use]
pub fn initial_guard_rows() -> Vec<GuardRow> {
    vec![
        GuardRow::Detectors(detectors_row()),
        GuardRow::Limits(limits_row()),
        GuardRow::Recycle(recycle_row()),
        GuardRow::Retention(retention_row()),
    ]
}

/// The initial `_guard` records, ascending by id. `nonce` is called once per
/// field in that order, so a fixed source gives the same records again.
///
/// # Errors
///
/// What `nonce` returns, or [`crate::Error::Invalid`] when a row would not
/// decode again.
pub fn initial_guard_records(nonce: &mut dyn FnMut() -> Result<Nonce>) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for row in initial_guard_rows() {
        let mut fields = Vec::new();
        for (name, value) in row.fields()? {
            fields.push(Field {
                name,
                nonce: nonce()?,
                value,
            });
        }
        out.push(Record {
            table: GUARD_TABLE.to_owned(),
            id: row.id().to_owned(),
            fields,
        });
    }
    Ok(out)
}

/// `groups`: `dial_rule` by `kind`, `scam_kw` by `typology`.
#[must_use]
pub fn groups_row() -> GuardRow {
    GuardRow::Groups(vec![
        ("dial_rule".to_owned(), vec!["kind".to_owned()]),
        ("scam_kw".to_owned(), vec!["typology".to_owned()]),
    ])
}

/// `protected`: the six top-level fields, ascending by `(table, field)`.
#[must_use]
pub fn protected_row() -> GuardRow {
    GuardRow::Protected(vec![
        ("dial_rule".to_owned(), "kind".to_owned()),
        ("dial_rule".to_owned(), "sim".to_owned()),
        ("scam_kw".to_owned(), "lang".to_owned()),
        ("scam_kw".to_owned(), "mode".to_owned()),
        ("scam_kw".to_owned(), "text".to_owned()),
        ("scam_kw".to_owned(), "typology".to_owned()),
    ])
}

/// Required groups of [`kw_lang_floor_rule`]: 78 dimension codes, then `[Null]`,
/// strictly ascending by CE bytes.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when a group does not encode.
pub fn kw_lang_required_groups() -> Result<Vec<Vec<Value>>> {
    let mut groups: Vec<Vec<Value>> = KW_LANG_CODES.iter().map(|code| vec![Value::Str((*code).to_owned())]).collect();
    groups.push(vec![Value::Null]);
    let mut keyed = Vec::with_capacity(groups.len());
    for group in groups {
        let key = super::ce_bytes(&Value::List(group.clone()))?;
        keyed.push((key, group));
    }
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(keyed.into_iter().map(|(_, group)| group).collect())
}

/// The hard `min_count` rule `kw-lang-floor`.
///
/// # Errors
///
/// As [`kw_lang_required_groups`] and [`Rule::check`].
pub fn kw_lang_floor_rule() -> Result<Rule> {
    let rule = Rule {
        id: KW_LANG_FLOOR_ID.to_owned(),
        table: "scam_kw".to_owned(),
        strength: Strength::Hard,
        kind: RuleKind::MinCount {
            dims: vec!["lang".to_owned()],
            min: 1,
            required: kw_lang_required_groups()?,
        },
    };
    rule.check()?;
    Ok(rule)
}

/// The `_guard` row `inv-kw-lang-floor`.
///
/// # Errors
///
/// As [`kw_lang_floor_rule`], or [`crate::Error::Invalid`] when the row
/// would not decode again.
pub fn kw_lang_floor_row() -> Result<GuardRow> {
    let row = GuardRow::invariant(kw_lang_floor_rule()?);
    row.fields()?;
    Ok(row)
}

/// The initial four rows plus `groups`, `protected`, and `inv-kw-lang-floor`,
/// ascending by id. This is the body of the signed step, not the default
/// init. `lexicon` is absent.
///
/// # Errors
///
/// As [`kw_lang_floor_row`], or [`crate::Error::Invalid`] when a row would
/// not decode again.
pub fn n102_pending_rows() -> Result<Vec<GuardRow>> {
    let mut rows = initial_guard_rows();
    rows.push(groups_row());
    rows.push(protected_row());
    rows.push(kw_lang_floor_row()?);
    rows.sort_by(|left, right| left.id().as_bytes().cmp(right.id().as_bytes()));
    for row in &rows {
        row.fields()?;
    }
    Ok(rows)
}

fn text(s: &str) -> Value {
    Value::Str(s.to_owned())
}

fn claim(kind: &str, eq: Vec<(String, Value)>, spec: Option<&str>) -> ClaimCond {
    ClaimCond {
        kind: kind.to_owned(),
        bound: Bound::Content,
        eq,
        spec_eq: spec.map(str::to_owned),
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    }
}

/// The grading ladder. `checker_spec` and `sim_spec` are
/// the hashes of the current checker and simulator; they are bound as
/// consts, so a new spec makes the old claims stop counting.
///
/// D1: every source checked by another family, and no source that does not
/// support the record. D2: an audit by another family on this content, no
/// open blocker or major finding, and an audit that is not in a batch
/// marked invalid. D3: the checker claim with the current spec. D4: a
/// passing simulation with the current spec.
///
/// # Errors
///
/// [`PolicyFault::Param`] for an empty or over-long spec.
pub fn grading_policy(checker_spec: &[u8], sim_spec: &[u8]) -> std::result::Result<Policy, PolicyFault> {
    let source = Cond::PerRef(PerRefCond {
        ns: "source".to_owned(),
        kind: "source_check".to_owned(),
        result: text("ok"),
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: true,
        not_in_batch_with: None,
    });
    let supports = Cond::NoField {
        path: parse_path("sources[].supports")?,
        eq: text("no"),
    };
    let audit = Cond::Claim(ClaimCond {
        family_not_writer: true,
        not_in_batch_with: Some("audit_batch_invalid".to_owned()),
        ..claim("audit", vec![("result".to_owned(), text("pass"))], None)
    });
    let findings = Cond::NoOpen(OpenCond {
        open: "finding".to_owned(),
        close: "finding_close".to_owned(),
        close_roles: vec!["maintainer".to_owned(), "owner".to_owned()],
        severity_in: vec![text("blocker"), text("major")],
    });
    let checked = Cond::Claim(claim("check", Vec::new(), Some(CONST_CHECKER_SPEC)));
    let simulated = Cond::Claim(claim(
        "sim_result",
        vec![("result".to_owned(), text("pass"))],
        Some(CONST_SIM_SPEC),
    ));
    let levels = vec![
        Level { id: 0, name: LEVEL_NAMES[0].to_owned(), require: None },
        Level { id: 1, name: LEVEL_NAMES[1].to_owned(), require: Some(Cond::All(vec![source, supports])) },
        Level { id: 2, name: LEVEL_NAMES[2].to_owned(), require: Some(Cond::All(vec![audit, findings])) },
        Level { id: 3, name: LEVEL_NAMES[3].to_owned(), require: Some(Cond::All(vec![checked])) },
        Level { id: 4, name: LEVEL_NAMES[4].to_owned(), require: Some(Cond::All(vec![simulated])) },
    ];
    let flags = vec![
        (FLAG_HUMAN.to_owned(), Cond::Claim(claim("human_confirm", Vec::new(), None))),
        (
            FLAG_RETIRED.to_owned(),
            Cond::Field {
                path: parse_path("retired")?,
                cmp: Cmp::Ne(Value::Null),
            },
        ),
        (FLAG_STALE.to_owned(), Cond::UpstreamStale),
    ];
    let consts = [(CONST_CHECKER_SPEC, checker_spec), (CONST_SIM_SPEC, sim_spec)]
        .into_iter()
        .map(|(name, bytes)| (name.to_owned(), bytes.to_vec()))
        .collect();
    Policy::build(levels, flags, consts)
}
