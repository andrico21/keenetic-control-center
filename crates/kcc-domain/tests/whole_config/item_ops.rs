//! (B) The operations on each kind of item: add and remove, or a reason none is offered.

use alloc::collections::BTreeSet;

use kcc_domain::registry;

use crate::{capture::TestResult, table, variants};

/// The item-kind table: `<item kind> | <add> | <remove>`.
const ITEMS: &str = include_str!("item_ops.txt");

/// Every registry write operation, as `DomainId/op`.
fn writes() -> BTreeSet<String> {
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

/// The problem of naming `operation`: a variant or a registry write that does not exist.
fn unknown(
    operation: &str,
    variants_found: &BTreeSet<String>,
    writes_found: &BTreeSet<String>,
) -> Option<String> {
    if operation == "MISSING" || operation.starts_with("UNMODELED: ") {
        return None;
    }
    if let Some(name) = operation.strip_prefix("op:") {
        return (!writes_found.contains(name))
            .then(|| format!("{operation}: no such registry write"));
    }
    let key = operation.replace("::", "/");
    (!variants_found.contains(&key)).then(|| format!("{operation}: no such change variant"))
}

/// The rows of the table with a `MISSING` operation: the item kind and the column.
fn missing() -> TestResult<Vec<String>> {
    Ok(table::rows(ITEMS, 3)?
        .into_iter()
        .flat_map(|fields| {
            let kind = fields.first().copied().unwrap_or_default();
            ["add", "remove"]
                .into_iter()
                .zip(fields.into_iter().skip(1))
                .filter(|(_, operation)| *operation == "MISSING")
                .map(move |(column, _)| format!("{kind}: no {column} operation"))
        })
        .collect())
}

/// Todo 31: every operation the item table names exists in the registry or the change enums.
#[test]
fn item_operations_name_existing_operations() -> TestResult {
    let variants_found: BTreeSet<String> = variants::sources()
        .into_iter()
        .flat_map(|(name, source)| {
            variants::parse(source, name)
                .into_iter()
                .map(move |variant| format!("{name}/{variant}"))
        })
        .collect();
    let writes_found = writes();
    let problems: Vec<String> = table::rows(ITEMS, 3)?
        .into_iter()
        .flat_map(|fields| fields.into_iter().skip(1))
        .filter_map(|operation| unknown(operation, &variants_found, &writes_found))
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("item operation problems:\n{}", problems.join("\n")).into())
    }
}

/// Todo 31, known defect: the DNS static records, domain lists, domain list entries and
/// routes have no remove operation, and a user needs one.
#[test]
#[ignore = "todo 32: DNS static records, domain lists and routes cannot be removed (and routes not added)"]
fn known_defect_every_item_kind_can_be_removed() -> TestResult {
    let lacking = missing()?;
    if lacking.is_empty() {
        Ok(())
    } else {
        Err(format!("item kinds without an operation:\n{}", lacking.join("\n")).into())
    }
}
