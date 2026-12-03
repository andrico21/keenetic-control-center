//! (B) The adds the item table does not name.
//!
//! Every write of the registry that adds is an item kind of the table or a row of
//! `item_exceptions.txt`, which also holds the adds of the CLI and the MCP tools that the
//! registry does not back.

use alloc::collections::{BTreeMap, BTreeSet};
use std::{fs, path::Path};

use kcc_domain::registry;
use serde_json::Value;

use crate::{
    capture::TestResult,
    item_ops::{ITEMS, WIDTH, writes},
    table, variants,
};

/// The exceptions: `<surface> | <name> | <reason>`.
pub(crate) const EXCEPTIONS: &str = include_str!("item_exceptions.txt");

/// The surfaces an exception row may name.
const SURFACES: [&str; 3] = ["registry", "cli", "mcp"];

/// The labels a reason starts with.
const LABELS: [&str; 6] = [
    "VALUE",
    "ACTION",
    "READ",
    "REMOVED-BY",
    "NOT-A-ROW",
    "DEFERRED",
];

/// The exception rows of `surface`: name and reason.
///
/// # Errors
///
/// A row of the file that does not have three fields.
pub(crate) fn rows(surface: &str) -> Result<BTreeMap<&'static str, &'static str>, String> {
    Ok(table::rows(EXCEPTIONS, 3)?
        .into_iter()
        .filter(|fields| fields.first() == Some(&surface))
        .filter_map(|fields| Some((*fields.get(1)?, *fields.get(2)?)))
        .collect())
}

/// The rows labelled `DEFERRED` of every surface, as `<name> <surface>`.
///
/// # Errors
///
/// A row of the file that does not have three fields.
pub(crate) fn deferred() -> Result<Vec<String>, String> {
    Ok(table::rows(EXCEPTIONS, 3)?
        .into_iter()
        .filter(|fields| {
            fields
                .get(2)
                .is_some_and(|reason| reason.starts_with("DEFERRED"))
        })
        .filter_map(|fields| Some(format!("{} {}", fields.get(1)?, fields.first()?)))
        .collect())
}

/// The registry write operations that add: their catalog command keeps a list with `no` (a
/// `multiple_input` command with a `no` form) or is an action, as `<DomainId>/<op>`.
fn add_operations() -> TestResult<BTreeSet<String>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/5.1");
    let mut adding = BTreeMap::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let document: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        for command in document
            .get("commands")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let flag = |name: &str| command.get(name).and_then(Value::as_bool) == Some(true);
            let action = command.get("kind").and_then(Value::as_str) == Some("Action");
            if let Some(name) = command.get("path").and_then(Value::as_str) {
                let _previous: Option<bool> = adding.insert(
                    name.to_owned(),
                    (flag("multiple_input") && flag("prefix_no")) || action,
                );
            }
        }
    }
    Ok(registry()
        .iter()
        .flat_map(|domain| {
            domain.write_ops.iter().map(move |op| {
                (
                    format!("{:?}/{}", domain.id, op.name),
                    op.catalog_path.to_owned(),
                )
            })
        })
        .filter(|(_, path)| adding.get(path).copied().unwrap_or(false))
        .map(|(name, _)| name)
        .collect())
}

/// The registry operations the item table names, directly or through a change variant.
fn named_operations() -> TestResult<BTreeSet<String>> {
    let variant_ops = variants::rows()?;
    let mut named = BTreeSet::new();
    for fields in table::rows(ITEMS, WIDTH)? {
        for cell in fields.iter().skip(1).take(2) {
            if let Some(op) = cell.strip_prefix("op:") {
                let _fresh = named.insert(op.to_owned());
            } else if let Some(row) = variant_ops.get(&cell.replace("::", "/")) {
                named.extend(row.ops.iter().map(|op| (*op).to_owned()));
            } else {
                tracing::trace!(cell, "an operation that names no registry write");
            }
        }
    }
    Ok(named)
}

/// Todo 36: every registry write that adds is an item kind or an exception with its reason.
///
/// An item kind is in the item table, so its removal is checked; an exception is a row of
/// `item_exceptions.txt`. A write that adds and is in neither fails here, and so does a row
/// that names no such write or names one the table also names.
#[test]
fn every_registry_add_is_an_item_kind_or_an_exception() -> TestResult {
    let adds = add_operations()?;
    let named = named_operations()?;
    let excepted = rows("registry")?;
    let every_write = writes();
    let mut problems = Vec::new();
    for operation in &adds {
        if !named.contains(operation) && !excepted.contains_key(operation.as_str()) {
            problems.push(format!(
                "{operation}: adds on the router, in neither item_ops.txt nor item_exceptions.txt"
            ));
        }
    }
    for (operation, reason) in &excepted {
        if !adds.contains(*operation) {
            problems.push(format!("{operation}: item_exceptions.txt names no add"));
        } else if named.contains(*operation) {
            problems.push(format!("{operation}: both an item kind and an exception"));
        } else if let Some(target) = reason
            .strip_prefix("REMOVED-BY ")
            .and_then(|rest| rest.split_once(": "))
            .map(|(target, _reason)| target)
            && !every_write.contains(target)
        {
            problems.push(format!(
                "{operation}: removed by {target}, which is no write"
            ));
        } else {
            tracing::trace!(operation, "an exception that holds");
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("registry adds:\n{}", problems.join("\n")).into())
    }
}

/// Todo 36: every row of the exceptions names a known surface, starts its reason with a known
/// label and appears once.
#[test]
fn exception_rows_name_a_surface_a_label_and_appear_once() -> TestResult {
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for fields in table::rows(EXCEPTIONS, 3)? {
        let [surface, name, reason] = fields.as_slice() else {
            continue;
        };
        if !SURFACES.contains(surface) {
            problems.push(format!("{surface} | {name}: no such surface"));
        }
        if !LABELS.iter().any(|label| reason.starts_with(label)) {
            problems.push(format!(
                "{surface} | {name}: the reason starts with no label"
            ));
        }
        if !seen.insert((*surface, *name)) {
            problems.push(format!("{surface} | {name}: listed twice"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("exception rows:\n{}", problems.join("\n")).into())
    }
}
