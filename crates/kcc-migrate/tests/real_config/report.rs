//! The value-free report of the dry runs: families, classes and counts only.

use alloc::collections::BTreeMap;
use core::fmt::Write as _;
use std::{env, fs::OpenOptions, io::Write as _};

use crate::{
    accounting::{Accounting, columns, totals},
    classes::{BOUND_COPY, CLASSES, PLAIN_COPY, RULE, TestResult, UNSUPPORTED},
};

/// What the numbers are, said before them every time.
const NOTHING_APPLIED: &str = "Nothing is applied: every number is the planner's classification of the source lines against a fake target's catalog and inventory. A line counted as default copy or as migrated by a rule is a line the planner would send; it has not been verified on a router.";

/// What the hardware-bound and secret-bearing class is.
const BOUND_NOTE: &str = "Default copy, secret-bearing or hardware-bound: lines sent that carry a secret (by the redaction registry of kcc-config) or are bound to router hardware, which the planner knows from its own evidence (the target reports the hardware, or the operator included the line). Lines whose hardware the target lacks or was not asked about are in the skipped class.";

/// Appends `section` to the report file `KCC_COVERAGE_REPORT` names, when it is set.
///
/// # Errors
///
/// The file cannot be written.
pub(crate) fn append(section: &str) -> TestResult {
    let Some(raw) = env::var_os("KCC_COVERAGE_REPORT") else {
        return Ok(());
    };
    let mut file = OpenOptions::new().create(true).append(true).open(raw)?;
    file.write_all(section.as_bytes())?;
    Ok(file.write_all(b"\n")?)
}

/// The per-family table of one dry run, the families whose lines do not all migrate and
/// the unsupported lines by family with the catalog's reason.
pub(crate) fn section(source: &str, target: &str, found: &Accounting) -> String {
    let heads = columns();
    let mut text = format!(
        "## Migration dry run ({source}) onto a fake {target}\n\n{NOTHING_APPLIED}\n\n{BOUND_NOTE}\n\n| family | {} |\n|{}\n",
        heads.join(" | "),
        "---|".repeat(heads.len().saturating_add(1))
    );
    let mut lost: Vec<&str> = Vec::new();
    for (family_name, counts) in &found.table {
        let row: Vec<usize> = heads
            .iter()
            .map(|class| counts.get(class).copied().unwrap_or_default())
            .collect();
        let shown: Vec<String> = row.iter().map(ToString::to_string).collect();
        let _written = writeln!(text, "| {family_name} | {} |", shown.join(" | "));
        let moved: usize = [RULE, PLAIN_COPY, BOUND_COPY]
            .iter()
            .filter_map(|class| counts.get(class))
            .fold(0, |sum, count| sum.saturating_add(*count));
        let others: usize = CLASSES
            .iter()
            .filter(|class| ![RULE, PLAIN_COPY, BOUND_COPY].contains(class))
            .filter_map(|class| counts.get(class))
            .fold(0, |sum, count| sum.saturating_add(*count));
        if moved == 0 && others > 0 {
            let _noted = writeln!(text, "|  ^ nothing of {family_name} migrates |");
        }
        if counts.keys().any(|class| *class == UNSUPPORTED) {
            lost.push(family_name);
        }
    }
    let shown: Vec<String> = totals(found).iter().map(ToString::to_string).collect();
    let _written = writeln!(text, "| **total** | {} |", shown.join(" | "));
    let _lost = writeln!(
        text,
        "\nFamilies with lines the target's catalog cannot build: {}.\n",
        lost.join(", ")
    );
    text.push_str(&unsupported_table(found));
    text.push_str(&evidence_line(found));
    text
}

/// The hardware-bound lines by the planner's evidence.
fn evidence_line(found: &Accounting) -> String {
    let bound: usize = found
        .evidence
        .values()
        .fold(0, |sum, count| sum.saturating_add(*count));
    let by_answer: Vec<String> = found
        .evidence
        .iter()
        .map(|(answer, count)| format!("{answer} {count}"))
        .collect();
    format!(
        "\nHardware-bound lines, from the planner's evidence: {bound} ({}).\n",
        by_answer.join(", ")
    )
}

/// The unsupported lines by family and the catalog's reason.
fn unsupported_table(found: &Accounting) -> String {
    let mut text = String::from(
        "Unsupported lines by family and catalog reason:\n\n| family | catalog reason | lines |\n|---|---|---|\n",
    );
    for ((family_name, why), lines) in &found.unsupported {
        let _written = writeln!(text, "| {family_name} | {why} | {lines} |");
    }
    text
}

/// How the classes move between two dry runs of the same source: a class, its count on the
/// first target, on the second, and the difference.
pub(crate) fn movement(first: (&str, &Accounting), second: (&str, &Accounting)) -> String {
    let (first_name, one) = first;
    let (second_name, two) = second;
    let heads = columns();
    let mut text = format!(
        "## Migration classes moved between targets\n\n| class | {first_name} | {second_name} | difference |\n|---|---|---|---|\n"
    );
    let moves: BTreeMap<&str, (usize, usize)> = heads
        .iter()
        .copied()
        .zip(totals(one).into_iter().zip(totals(two)))
        .collect();
    for (class, (before, after)) in &moves {
        let _written = writeln!(
            text,
            "| {class} | {before} | {after} | {:+} |",
            i128::try_from(*after)
                .unwrap_or_default()
                .saturating_sub(i128::try_from(*before).unwrap_or_default())
        );
    }
    text
}
