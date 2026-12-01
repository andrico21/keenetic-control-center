//! (C) The read inventory: every registry read is counted or listed as no table.

use alloc::collections::BTreeSet;

use kcc_domain::registry;

use crate::{capture::TestResult, count_sources::READS, table};

/// The reads that are no table: `<DomainId>/<op> | <reason>`.
const NOT_TABLES: &str = include_str!("not_tables.txt");

/// Every registry read, as `DomainId/op`.
fn registry_reads() -> BTreeSet<String> {
    registry()
        .iter()
        .flat_map(|domain| {
            domain
                .read_ops
                .iter()
                .map(move |op| format!("{:?}/{}", domain.id, op.name))
        })
        .collect()
}

/// Todo 31: every registry read has a table count or a reason it is no table, and every
/// count and reason names a registry read.
#[test]
fn every_registry_read_is_counted_or_listed() -> TestResult {
    let reads = registry_reads();
    let counted: BTreeSet<String> = READS
        .iter()
        .map(|(name, _, _)| name.split('#').next().unwrap_or_default().to_owned())
        .collect();
    let listed: BTreeSet<String> = table::rows(NOT_TABLES, 2)?
        .into_iter()
        .map(|fields| fields.first().copied().unwrap_or_default().to_owned())
        .collect();
    let mut problems: Vec<String> = reads
        .iter()
        .filter(|key| !counted.contains(*key) && !listed.contains(*key))
        .map(|key| format!("{key}: a registry read neither counted nor listed as no table"))
        .collect();
    problems.extend(
        counted
            .iter()
            .chain(listed.iter())
            .filter(|key| !reads.contains(*key))
            .map(|key| format!("{key}: a row the registry lacks")),
    );
    problems.extend(
        counted
            .intersection(&listed)
            .map(|key| format!("{key}: both counted and listed as no table")),
    );
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("read inventory problems:\n{}", problems.join("\n")).into())
    }
}
