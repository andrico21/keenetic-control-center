//! (B) Operations replay: every registry write operation is replayed on the real
//! configuration or listed with the reason it is not, and no replayed operation meets an
//! answer kcc cannot read.

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::Write as _;

use kcc_domain::registry;
use kcc_testkit::log_capture;

use crate::{
    capture::TestResult,
    outcome::{self, Outcome},
    refusals,
    replay_ops::{Outcomes, Replayed, replay},
    report, source,
    support::Fixture,
    table, variants,
};

/// The operations table: `<DomainId> | <operation> | replayed or not driven: <reason>`.
const OPERATIONS: &str = include_str!("operations.txt");

/// The tracing target of kcc's decode warnings.
const DECODE_TARGET: &str = "kcc_domain::decode";

/// Every row of the operations table, keyed by `DomainId/operation`.
fn rows() -> TestResult<BTreeMap<String, &'static str>> {
    Ok(table::rows(OPERATIONS, 3)?
        .into_iter()
        .map(|fields| {
            let key = format!(
                "{}/{}",
                fields.first().copied().unwrap_or_default(),
                fields.get(1).copied().unwrap_or_default()
            );
            (key, fields.get(2).copied().unwrap_or_default())
        })
        .collect())
}

/// Every registry write operation, as `DomainId/operation`.
fn registry_writes() -> BTreeSet<String> {
    registry()
        .iter()
        .flat_map(|domain| {
            domain
                .write_ops
                .iter()
                .map(move |op| format!("{:?}/{}", domain.id, op.name))
        })
        .collect()
}

/// Todo 31: every registry write operation is replayed or listed.
///
/// Each has a row (or a variant row naming it), replayed or not driven with a reason, every
/// row names a registry write, and every
/// variant of every change enum has a row.
#[test]
fn every_write_operation_is_replayed_or_listed() -> TestResult {
    let listed = rows()?;
    let variant_rows = variants::rows()?;
    let writes = registry_writes();
    let covered = variants::covered_ops(&variant_rows);
    let mut problems: Vec<String> = writes
        .iter()
        .filter(|key| !listed.contains_key(*key) && !covered.contains(*key))
        .map(|key| format!("{key}: a registry write with no row"))
        .collect();
    problems.extend(
        listed
            .keys()
            .chain(covered.iter())
            .filter(|key| !writes.contains(*key))
            .map(|key| format!("{key}: a row the registry lacks")),
    );
    problems.extend(
        listed
            .iter()
            .filter(|(_, how)| **how != "replayed" && !how.starts_with("not driven: "))
            .map(|(key, _)| format!("{key}: neither replayed nor not driven with a reason")),
    );
    problems.extend(variants::problems(&variants::sources(), &variant_rows));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("operation table problems:\n{}", problems.join("\n")).into())
    }
}

/// Todo 31: a variant added to a change enum, a row for a variant the enum lacks and a row
/// without a reason are each one problem.
#[test]
fn variant_problems_name_variants_without_rows_and_rows_without_variants() {
    let source = "pub enum PlantedChange {\n    /// doc\n    Added { name: String },\n    Kept(u8),\n    Plain,\n}\n";
    let row = |status: &'static str| variants::Row {
        ops: vec!["Dns/route"],
        status,
    };
    let listed: BTreeMap<String, variants::Row> = [
        ("PlantedChange/Kept".to_owned(), row("replayed")),
        ("PlantedChange/Plain".to_owned(), row("not driven")),
        ("PlantedChange/Removed".to_owned(), row("replayed")),
    ]
    .into();

    let found = variants::problems(&[("PlantedChange", source)], &listed);

    assert_eq!(
        found,
        [
            "PlantedChange/Added: a change variant with no row",
            "PlantedChange/Plain: neither replayed nor not driven with a reason",
            "PlantedChange/Removed: a row the enum lacks"
        ]
    );
}

/// The row key of `replayed`: `DomainId/op`, or `Enum/Variant` for a change enum value.
pub(crate) fn key_of(replayed: &Replayed) -> String {
    match (&replayed.variant, variants::enum_of(replayed.domain)) {
        (Some(variant), Some(name)) => format!("{name}/{variant}"),
        (Some(_) | None, _) => format!("{:?}/{}", replayed.domain, replayed.op),
    }
}

/// The problems of `outcomes` against the tables `listed` and `variant_rows`, and its
/// refusals against `refusal_rows` (`on_capture` tells which sources' rows are due).
fn problems(
    outcomes: &Outcomes,
    tables: (&BTreeMap<String, &str>, &BTreeMap<String, variants::Row>),
    refusal_rows: &BTreeMap<(String, String), refusals::Row>,
    on_capture: bool,
) -> Vec<String> {
    let (listed, variant_rows) = tables;
    let status = |key: &str| {
        variant_rows
            .get(key)
            .map(|row| row.status)
            .or_else(|| listed.get(key).copied())
    };
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut refused = BTreeSet::new();
    for (index, replayed) in outcomes.iter().enumerate() {
        let key = key_of(replayed);
        if status(&key) != Some("replayed") {
            found.push(format!("{key}: replayed but not marked replayed"));
        }
        match &replayed.outcome {
            Outcome::Unreadable(detail) => {
                found.push(format!(
                    "{key} (target {index}): could not read the answer: {detail}"
                ));
            }
            Outcome::Failed(class) => found.push(format!("{key} (target {index}): {class}")),
            Outcome::Refused(variant) => {
                let _first: bool = refused.insert((key.clone(), variant.clone()));
            }
            Outcome::Verified | Outcome::ReadBack | Outcome::Planned => {}
        }
        let _first: bool = seen.insert(key);
    }
    let marked = listed
        .iter()
        .map(|(key, how)| (key, *how))
        .chain(variant_rows.iter().map(|(key, row)| (key, row.status)));
    found.extend(
        marked
            .filter(|(key, how)| *how == "replayed" && !seen.contains(*key))
            .map(|(key, _)| format!("{key}: marked replayed but no target was replayed")),
    );
    found.extend(refusals::problems(&refused, refusal_rows, on_capture));
    found
}

/// The value-free outcome table of `outcomes`.
fn summary(
    source: &str,
    outcomes: &Outcomes,
    listed: &BTreeMap<String, &str>,
    variant_rows: &BTreeMap<String, variants::Row>,
) -> String {
    let mut counts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for replayed in outcomes {
        let classes = counts.entry(key_of(replayed)).or_default();
        let count = classes
            .entry(outcome::label(&replayed.outcome))
            .or_default();
        *count = count.saturating_add(1);
    }
    let mut text =
        format!("## Operations replay ({source})\n\n| operation | outcomes |\n|---|---|\n");
    for (key, classes) in &counts {
        let shown: Vec<String> = classes
            .iter()
            .map(|(class, count)| format!("{class} {count}"))
            .collect();
        let _written = writeln!(text, "| {key} | {} |", shown.join(", "));
    }
    let not_driven = listed
        .values()
        .filter(|how| **how != "replayed")
        .count()
        .saturating_add(
            variant_rows
                .values()
                .filter(|row| row.status != "replayed")
                .count(),
        );
    let _written = writeln!(
        text,
        "\nRegistry writes: {}; change variants: {}; rows replayed: {}; not driven: {not_driven}; outcomes: {}; acceptable: {}.",
        registry_writes().len(),
        variant_rows.len(),
        counts.len(),
        outcomes.len(),
        outcomes
            .iter()
            .filter(|replayed| outcome::acceptable(&replayed.outcome))
            .count()
    );
    text
}

/// Replays every driven operation on the replay source: its outcomes, the decode warnings it
/// logged (one per warning line) and the name of the source.
pub(crate) async fn run() -> TestResult<(Outcomes, Vec<String>, &'static str)> {
    let (replay_source, name) = source()?;
    let fixture = Fixture::spawn_builder(replay_source.builder()?, None).await?;
    let (logs, guard) = log_capture::start();
    let outcomes = replay(&fixture, &replay_source.rc_tree()).await?;
    drop(guard);
    fixture.shutdown().await?;
    let warnings = logs
        .lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains(DECODE_TARGET))
        .map(|line| format!("decode warning logged ({DECODE_TARGET}): {line}"))
        .collect();
    Ok((outcomes, warnings, name))
}

/// Replays every driven operation on the replay source: every problem (decode warnings
/// included) and the value-free summary.
async fn replay_run() -> TestResult<(Vec<String>, String)> {
    let (outcomes, warnings, name) = run().await?;
    let listed = rows()?;
    let variant_rows = variants::rows()?;
    let mut found = problems(
        &outcomes,
        (&listed, &variant_rows),
        &refusals::rows()?,
        name == "capture",
    );
    found.extend(warnings);
    Ok((found, summary(name, &outcomes, &listed, &variant_rows)))
}

/// Todo 31: every replayed operation reads the real shapes.
///
/// Each, planned and sent through the protected workflow on the items of the real
/// configuration, is verified, refused with a typed reason or read
/// back as unchanged by the static replay, and nothing it reads (pre-reads, the
/// management check, read-backs) fails to decode or logs a decode warning. Known defects
#[tokio::test]
async fn replayed_operations_read_the_real_shapes() -> TestResult {
    let (found, text) = replay_run().await?;
    report::append(&text)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("replay problems:\n{}", found.join("\n")).into())
    }
}

/// Todo 31, defect fixed by todo 32: enabling a VPN connection (and every planner with the
/// management check) reads `show rc interface`, whose bridge `inherit` member a real router
/// answers as an object.
#[tokio::test]
async fn bridge_inherit_object_is_read() -> TestResult {
    let (found, _) = replay_run().await?;
    let hits: Vec<&String> = found
        .iter()
        .filter(|problem| problem.contains("inherit: found object, expected a sequence"))
        .collect();
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} operations cannot read the answer:\n{}",
            hits.len(),
            hits.iter()
                .map(|hit| hit.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        )
        .into())
    }
}
