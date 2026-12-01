//! (A) The inventory check: every family of a configuration is modelled or listed.

use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::Write as _;

use kcc_domain::registry;
use kcc_testkit::capture::{families::Family, replay::Replay};

use crate::{capture::TestResult, table};

/// The family table: `<family> | <DomainId or UNMODELLED> | <shown or reason> | <ops>`.
const FAMILIES: &str = include_str!("families.txt");

/// One row of the family table.
pub(crate) struct Row {
    /// Family name.
    pub family: &'static str,
    /// `Debug` name of the decoding domain, or `UNMODELLED`.
    pub domain: &'static str,
    /// Where kcc shows it, or why it is not modelled.
    pub shown: &'static str,
    /// The registry write operations that change it.
    pub ops: Vec<&'static str>,
}

/// The rows of the family table.
pub(crate) fn table() -> TestResult<Vec<Row>> {
    Ok(table::rows(FAMILIES, 4)?
        .into_iter()
        .map(|fields| Row {
            family: fields.first().copied().unwrap_or_default(),
            domain: fields.get(1).copied().unwrap_or_default(),
            shown: fields.get(2).copied().unwrap_or_default(),
            ops: fields
                .get(3)
                .map_or_default(|ops| ops.split_whitespace().collect()),
        })
        .collect())
}

/// The roots of the `show rc` tree that hold configuration: a root that is only the
/// router's error status (a refused node) holds none.
pub(crate) fn rc_roots(replay: &Replay) -> BTreeSet<String> {
    replay
        .rc_tree()
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, node)| {
            !node
                .as_object()
                .is_some_and(|members| members.len() == 1 && members.contains_key("status"))
        })
        .map(|(root, _)| root.clone())
        .collect()
}

/// Problems of a modelled row: a domain or an operation the registry lacks.
fn registry_problems(row: &Row) -> Vec<String> {
    if row.domain == "UNMODELLED" {
        return Vec::new();
    }
    let Some(domain) = registry()
        .iter()
        .find(|domain| format!("{:?}", domain.id) == row.domain)
    else {
        return vec![format!("{}: no registry domain {}", row.family, row.domain)];
    };
    row.ops
        .iter()
        .filter(|op| !domain.write_ops.iter().any(|write| write.name == **op))
        .map(|op| format!("{}: {} has no write operation {op}", row.family, row.domain))
        .collect()
}

/// The inventory problems of `found` families and `roots` against `rows`.
pub(crate) fn problems(
    found: &BTreeMap<String, Family>,
    roots: &BTreeSet<String>,
    rows: &[Row],
) -> Vec<String> {
    let mut problems: Vec<String> = rows.iter().flat_map(registry_problems).collect();
    for (name, family) in found {
        if !rows.iter().any(|row| row.family == name) {
            problems.push(format!(
                "family {name}: {} lines in {} commands, neither modelled nor listed",
                family.lines, family.items
            ));
        }
    }
    for root in roots {
        let prefix = format!("{root} ");
        if !rows
            .iter()
            .any(|row| row.family == root || row.family.starts_with(&prefix))
        {
            problems.push(format!("show rc root {root}: neither modelled nor listed"));
        }
    }
    problems
}

/// The value-free inventory table of `found` against `rows`.
pub(crate) fn summary(source: &str, found: &BTreeMap<String, Family>, rows: &[Row]) -> String {
    let mut text = format!(
        "## Inventory ({source})\n\n| family | commands | lines | domain | shown or reason | operations |\n|---|---|---|---|---|---|\n"
    );
    let (mut modelled, mut unmodelled) = (0_usize, 0_usize);
    for (name, family) in found {
        let listed = rows.iter().find(|row| row.family == name);
        let (domain, shown, ops) = listed.map_or(("UNLISTED", "", 0), |row| {
            (row.domain, row.shown, row.ops.len())
        });
        if domain == "UNMODELLED" || domain == "UNLISTED" {
            unmodelled = unmodelled.saturating_add(family.lines);
        } else {
            modelled = modelled.saturating_add(family.lines);
        }
        let _written = writeln!(
            text,
            "| {name} | {} | {} | {domain} | {shown} | {ops} |",
            family.items, family.lines
        );
    }
    let _written = writeln!(
        text,
        "\nFamilies: {}. Lines in modelled families: {modelled}; in unmodelled families: {unmodelled}.",
        found.len()
    );
    text
}
