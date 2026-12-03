// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `ExportEstimator` and trust-loss arithmetic (report keys 11 and 12).
//!
//! The estimate is a pure function of the two snapshots, the changed keys,
//! the level pairs, and the registered exports. It reads no file, clock,
//! environment, or hash-seeded map, so the local machine and CI get the same
//! rows and the same `report_hash`. The physical file length belongs to the
//! local capacity note ([`Estimator::run_local`]) and never to a report row.
//!
//! An export is affected when a changed key has a readable version in the
//! export on either side. Only affected exports get a row, and they are
//! recomputed from both whole snapshots: `exact` adds the real contribution
//! of every record, `estimate` scales that sum by an integer ratio and
//! rounds up. A masked or held version has no readable content, so no export
//! contains it.
//!
//! [`measure_kw_lang_floor`] judges `inv-kw-lang-floor` on a synthetic
//! `scam_kw` table of the pack's scale (3,304 words, 80 languages). It
//! reads no pack file. A hard rule that comes back unverified would reject
//! every such step; the measure says so and does not change the rule.

use std::collections::{BTreeMap, BTreeSet};

use super::defaults::{self, KW_LANG_CODES, KW_NULL_LANGS, KW_SYNTH_LANGUAGES, KW_SYNTH_WORDS};
use super::invariant::{self, Materials, Root};
use super::{ExportKind, ExportRow, InvariantStatus, Key, Overlay, Snapshot, UnverifiedCause, Version, ce_bytes};
use crate::ce::Value;
use crate::error::{Error, Result};
use crate::record::{Field, Record};

/// How an export size is produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accuracy {
    /// The sum of the exact record contributions.
    Exact,
    /// The sum scaled by `num / den`, rounded up. Both are above 0.
    Ratio {
        /// Numerator.
        num: u32,
        /// Denominator.
        den: u32,
    },
}

/// One registered formal export.
pub trait Export {
    /// Registered name: 1 to 255 bytes, no NUL.
    fn name(&self) -> &str;
    /// Export version, 0 or more.
    fn version(&self) -> i64;
    /// How the size is produced.
    fn accuracy(&self) -> Accuracy;
    /// Bytes the export has whatever it holds (header, footer).
    fn fixed_bytes(&self) -> u64;
    /// The export must not be larger than this many bytes; `None` is no
    /// limit. A size equal to the limit is allowed.
    fn limit_bytes(&self) -> Option<u64>;
    /// Bytes `record` adds to the export, `None` when the export does not
    /// hold it.
    ///
    /// # Errors
    ///
    /// When the record cannot be measured.
    fn contribution(&self, table: &str, record: &Record) -> Result<Option<u64>>;
}

/// An export of the records of one table: each adds `record_bytes`, plus
/// the name length and canonical-encoded length of each listed field (every
/// field when none is listed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableExport {
    /// Registered name.
    pub name: String,
    /// Version.
    pub version: i64,
    /// Table held.
    pub table: String,
    /// Fields written; empty writes all.
    pub fields: Vec<String>,
    /// Bytes per record besides its fields.
    pub record_bytes: u64,
    /// Bytes of the whole export besides its records.
    pub fixed: u64,
    /// Size accuracy.
    pub accuracy: Accuracy,
    /// Largest allowed size.
    pub limit: Option<u64>,
}

impl Export for TableExport {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> i64 {
        self.version
    }

    fn accuracy(&self) -> Accuracy {
        self.accuracy
    }

    fn fixed_bytes(&self) -> u64 {
        self.fixed
    }

    fn limit_bytes(&self) -> Option<u64> {
        self.limit
    }

    fn contribution(&self, table: &str, record: &Record) -> Result<Option<u64>> {
        if table != self.table {
            return Ok(None);
        }
        let mut bytes = self.record_bytes;
        for f in &record.fields {
            if !self.fields.is_empty() && !self.fields.contains(&f.name) {
                continue;
            }
            let encoded = ce_bytes(&f.value)?.len();
            bytes = bytes
                .checked_add(f.name.len() as u64)
                .and_then(|b| b.checked_add(encoded as u64))
                .ok_or_else(|| limit("export record bytes"))?;
        }
        Ok(Some(bytes))
    }
}

fn limit(what: &'static str) -> Error {
    Error::Limit {
        what,
        max: i64::MAX as u64,
    }
}

/// What the exports gave for a step.
pub trait ExportEstimator {
    /// Report key 12 rows for the step from `before` to `after`, ascending
    /// by name, one per affected export.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when a size passes `i64`; what a measure returns.
    fn estimate(&self, before: &Snapshot, after: &Snapshot, changed: &[Key]) -> Result<Vec<ExportRow>>;
}

/// The registered exports, ascending by name.
pub struct Estimator {
    exports: Vec<Box<dyn Export>>,
}

impl Estimator {
    /// Registers exports in any order.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty, NUL, or over-long name, a repeated
    /// name, a negative version, or a ratio with a zero part.
    pub fn new(mut exports: Vec<Box<dyn Export>>) -> Result<Self> {
        for e in &exports {
            let name = e.name();
            if name.is_empty() || name.len() > 255 || name.contains('\0') {
                return Err(Error::invalid("export name is empty, over 255 bytes, or has NUL"));
            }
            if e.version() < 0 {
                return Err(Error::invalid("export version is negative"));
            }
            if matches!(e.accuracy(), Accuracy::Ratio { num: 0, .. } | Accuracy::Ratio { den: 0, .. }) {
                return Err(Error::invalid("export ratio has a zero part"));
            }
        }
        exports.sort_by(|a, b| a.name().as_bytes().cmp(b.name().as_bytes()));
        if exports.windows(2).any(|w| w[0].name() == w[1].name()) {
            return Err(Error::invalid("export name is registered twice"));
        }
        Ok(Self { exports })
    }

    /// The registered names, ascending.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.exports.iter().map(|e| e.name()).collect()
    }

    fn holds(e: &dyn Export, key: &Key, snap: &Snapshot) -> Result<bool> {
        match snap.get(key).and_then(|v| v.readable()) {
            Some(rec) => Ok(e.contribution(&key.0, rec)?.is_some()),
            None => Ok(false),
        }
    }

    fn size(e: &dyn Export, snap: &Snapshot) -> Result<i64> {
        let mut raw = e.fixed_bytes();
        for (key, v) in snap {
            let Some(rec) = v.readable() else { continue };
            if let Some(n) = e.contribution(&key.0, rec)? {
                raw = raw.checked_add(n).ok_or_else(|| limit("export bytes"))?;
            }
        }
        let size = match e.accuracy() {
            Accuracy::Exact => u128::from(raw),
            Accuracy::Ratio { num, den } => (u128::from(raw) * u128::from(num)).div_ceil(u128::from(den)),
        };
        i64::try_from(size).map_err(|_| limit("export bytes"))
    }

    /// The exports whose estimated size is over their limit, ascending. A
    /// size equal to the limit is not over it.
    #[must_use]
    pub fn over_limit(&self, rows: &[ExportRow]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for row in rows {
            let over = self
                .exports
                .iter()
                .find(|e| e.name() == row.name)
                .and_then(|e| e.limit_bytes())
                .is_some_and(|max| u64::try_from(row.after).is_ok_and(|after| after > max));
            if over {
                out.push(row.name.clone());
            }
        }
        out.sort();
        out
    }
}

impl ExportEstimator for Estimator {
    fn estimate(&self, before: &Snapshot, after: &Snapshot, changed: &[Key]) -> Result<Vec<ExportRow>> {
        let mut rows = Vec::new();
        for e in &self.exports {
            let mut affected = false;
            for key in changed {
                if Self::holds(e.as_ref(), key, before)? || Self::holds(e.as_ref(), key, after)? {
                    affected = true;
                    break;
                }
            }
            if !affected {
                continue;
            }
            rows.push(ExportRow {
                name: e.name().to_owned(),
                before: Self::size(e.as_ref(), before)?,
                after: Self::size(e.as_ref(), after)?,
                kind: match e.accuracy() {
                    Accuracy::Exact => ExportKind::Exact,
                    Accuracy::Ratio { .. } => ExportKind::Estimate,
                },
                version: e.version(),
            });
        }
        Ok(rows)
    }
}

/// Report key 11 loss: the levels records fell, and how many.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelDrops {
    /// `(from level, to level, count)`, ascending by `(from, to)`, `from >
    /// to`, no zero count.
    pub records_dropped: Vec<(i64, i64, i64)>,
    /// The sum over every dropped record of `from - to`: the number of
    /// levels lost.
    pub loss_weight: i64,
}

/// Counts the records that fell. `levels` holds `(before, after)` of each
/// record that is still there and readable after the step; a deleted or
/// unreadable record is scored by A1, not here. A record that stays or
/// rises is not a drop.
///
/// # Errors
///
/// [`Error::Limit`] when a count or the sum passes `i64`.
pub fn level_drops(levels: &[(u8, u8)]) -> Result<LevelDrops> {
    let mut pairs: BTreeMap<(i64, i64), i64> = BTreeMap::new();
    let mut loss_weight = 0i64;
    for &(from, to) in levels {
        if from > to {
            let n = pairs.entry((i64::from(from), i64::from(to))).or_insert(0);
            *n = n.checked_add(1).ok_or_else(|| limit("guard level drops"))?;
            loss_weight = loss_weight
                .checked_add(i64::from(from - to))
                .ok_or_else(|| limit("guard loss weight"))?;
        }
    }
    Ok(LevelDrops {
        records_dropped: pairs.into_iter().map(|((from, to), n)| (from, to, n)).collect(),
        loss_weight,
    })
}

/// What an estimate reads.
#[derive(Clone, Copy, Debug)]
pub struct EstimateInput<'a> {
    /// The base snapshot.
    pub before: &'a Snapshot,
    /// The snapshot after the step.
    pub after: &'a Snapshot,
    /// Keys the step changed, in any order.
    pub changed: &'a [Key],
    /// `(before, after)` levels for [`level_drops`].
    pub levels: &'a [(u8, u8)],
}

/// The deterministic part of a preview: everything that may enter a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Estimate {
    /// Report key 12.
    pub exports: Vec<ExportRow>,
    /// Exports over their limit.
    pub over_limit: Vec<String>,
    /// Report key 11 loss.
    pub drops: LevelDrops,
}

/// The local view of the file size. It depends on this machine's file and
/// never enters a report or its hash.
#[cfg(feature = "store")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityNote {
    /// File size the note was made for.
    pub file_bytes: u64,
    /// At or past the warning size.
    pub warn: bool,
    /// At or past the normal write limit.
    pub full: bool,
}

impl Estimator {
    /// The report part of a preview.
    ///
    /// # Errors
    ///
    /// As [`ExportEstimator::estimate`] and [`level_drops`].
    pub fn run(&self, input: &EstimateInput<'_>) -> Result<Estimate> {
        let exports = self.estimate(input.before, input.after, input.changed)?;
        let over_limit = self.over_limit(&exports);
        Ok(Estimate {
            exports,
            over_limit,
            drops: level_drops(input.levels)?,
        })
    }

    /// [`Estimator::run`] with the local capacity note for a file of
    /// `file_bytes` under `limits`. The estimate does not depend on
    /// `file_bytes`.
    ///
    /// # Errors
    ///
    /// As [`Estimator::run`], and [`Error::Invalid`] for limits that would
    /// not decode.
    #[cfg(feature = "store")]
    pub fn run_local(
        &self,
        input: &EstimateInput<'_>,
        file_bytes: u64,
        limits: &super::LimitsRow,
    ) -> Result<(Estimate, CapacityNote)> {
        let estimate = self.run(input)?;
        let space = limits.space_limits()?.report(file_bytes, 0);
        Ok((
            estimate,
            CapacityNote {
                file_bytes,
                warn: space.warn,
                full: space.cause.is_some(),
            },
        ))
    }
}

/// Scan budget `guard::gate` and `guard::local_write` pass, with no facet
/// index: the one `invariant::SCAN_LIMIT` all three read. A table larger
/// than this, with no index, is unverified.
pub const KW_LANG_FLOOR_SCAN_LIMIT: usize = super::invariant::SCAN_LIMIT;

/// One judgement of `inv-kw-lang-floor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LangFloorJudgement {
    /// `ok`, `violated`, or `unverified`.
    pub status: InvariantStatus,
    /// Causes when [`Self::status`] is unverified, in code order. Empty otherwise.
    pub causes: Vec<UnverifiedCause>,
}

/// The load check required before the hard rule is signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LangFloorLoad {
    /// Rows in the synthetic table.
    pub words: usize,
    /// Languages in the synthetic table, including the two that project to `Null`.
    pub languages: usize,
    /// Required groups: 78 codes plus `[Null]`.
    pub required_groups: usize,
    /// Scan budget the two judgements used.
    pub scan_limit: usize,
    /// First activation: the rule is new, so the whole table is scanned.
    pub activation: InvariantStatus,
    /// One text edit of one row, no facet index.
    pub daily_edit: InvariantStatus,
    /// `true` when activation or the daily edit is unverified. A hard rule
    /// would then reject the step (`inv-unverified`) even though the counts
    /// were not shown to be short. A real violation is not this flag.
    pub would_block_all: bool,
}

fn judgement(outcome: invariant::Outcome) -> LangFloorJudgement {
    LangFloorJudgement {
        status: outcome.status(),
        causes: outcome.unverified_causes(),
    }
}

fn keyword_languages() -> Vec<String> {
    let mut langs: Vec<String> = KW_LANG_CODES.iter().copied().map(str::to_owned).collect();
    langs.extend(KW_NULL_LANGS.iter().copied().map(str::to_owned));
    langs
}

fn spread(words: usize, languages: usize) -> Vec<usize> {
    let base = words / languages;
    let extra = words % languages;
    (0..languages).map(|i| base + usize::from(i < extra)).collect()
}

fn keyword_record(lang: &str, index: usize) -> Record {
    let nonce = [0x15; 16];
    let field = |name: &str, value: Value| Field { name: name.to_owned(), nonce, value };
    Record {
        table: "scam_kw".to_owned(),
        id: format!("s/{lang}/{index:04}"),
        fields: vec![
            field("lang", Value::Str(lang.to_owned())),
            field("mode", Value::Str("word".to_owned())),
            field("text", Value::Str(format!("t{index:04}"))),
            field("typology", Value::Str("toll_fraud".to_owned())),
        ],
    }
}

/// The synthetic `scam_kw` table: [`KW_SYNTH_WORDS`] rows across
/// [`KW_SYNTH_LANGUAGES`] languages. Every required group has at least one
/// row. Text is synthetic.
///
/// # Errors
///
/// [`Error::Invalid`] when the built table is not that size.
pub fn synth_keyword_root() -> Result<Snapshot> {
    let langs = keyword_languages();
    if langs.len() != KW_SYNTH_LANGUAGES {
        return Err(Error::invalid("synthetic language list is not 80"));
    }
    let counts = spread(KW_SYNTH_WORDS, langs.len());
    if counts.iter().sum::<usize>() != KW_SYNTH_WORDS {
        return Err(Error::invalid("synthetic keyword corpus is not 3304 rows"));
    }
    let mut root = Snapshot::new();
    for (lang, count) in langs.iter().zip(counts) {
        for index in 0..count {
            let rec = keyword_record(lang, index);
            root.insert((rec.table.clone(), rec.id.clone()), Version::Full(rec));
        }
    }
    if root.len() != KW_SYNTH_WORDS {
        return Err(Error::invalid("synthetic keyword corpus is not 3304 rows"));
    }
    Ok(root)
}

/// Full judgement of `inv-kw-lang-floor` on `root` (no scan cap).
///
/// # Errors
///
/// As [`defaults::kw_lang_floor_rule`] and [`invariant::evaluate_full`].
pub fn judge_kw_lang_floor(root: &Snapshot) -> Result<LangFloorJudgement> {
    let rule = defaults::kw_lang_floor_rule()?;
    Ok(judgement(invariant::evaluate_full(&rule, Root::of(root))?))
}

/// One step. `activating` puts the rule in `new_rules`, so the whole table
/// is scanned. The materials have no facet index.
///
/// # Errors
///
/// As [`defaults::kw_lang_floor_rule`] and [`invariant::evaluate_step`].
pub fn judge_kw_lang_floor_step(
    base: &Snapshot,
    overlay: &Overlay,
    scan_limit: usize,
    activating: bool,
) -> Result<LangFloorJudgement> {
    let rule = defaults::kw_lang_floor_rule()?;
    let materials = Materials { scan_limit, ..Materials::default() };
    let mut new_rules = BTreeSet::new();
    if activating {
        new_rules.insert(rule.id.clone());
    }
    let step = invariant::Step {
        base,
        overlay,
        materials: &materials,
        new_rules: &new_rules,
    };
    Ok(judgement(invariant::evaluate_step(&rule, &step)?))
}

fn edit_one_text(root: &Snapshot) -> Result<Overlay> {
    let (key, version) = root.iter().next().ok_or_else(|| Error::invalid("synthetic corpus is empty"))?;
    let rec = version.readable().ok_or_else(|| Error::invalid("synthetic row is not readable"))?;
    let mut edited = rec.clone();
    let text = edited
        .fields
        .iter_mut()
        .find(|field| field.name == "text")
        .ok_or_else(|| Error::invalid("synthetic row has no text"))?;
    text.value = Value::Str("t-edited".to_owned());
    let mut overlay = Overlay::new();
    overlay.insert(key.clone(), Some(Version::Full(edited)));
    Ok(overlay)
}

/// Activation and one daily edit at `scan_limit`, on [`synth_keyword_root`].
///
/// # Errors
///
/// As [`synth_keyword_root`] and [`judge_kw_lang_floor_step`].
pub fn measure_kw_lang_floor(scan_limit: usize) -> Result<LangFloorLoad> {
    let root = synth_keyword_root()?;
    let activation = judge_kw_lang_floor_step(&root, &Overlay::new(), scan_limit, true)?;
    let daily = judge_kw_lang_floor_step(&root, &edit_one_text(&root)?, scan_limit, false)?;
    let would_block_all =
        activation.status == InvariantStatus::Unverified || daily.status == InvariantStatus::Unverified;
    Ok(LangFloorLoad {
        words: root.len(),
        languages: KW_SYNTH_LANGUAGES,
        required_groups: defaults::kw_lang_required_groups()?.len(),
        scan_limit,
        activation: activation.status,
        daily_edit: daily.status,
        would_block_all,
    })
}
