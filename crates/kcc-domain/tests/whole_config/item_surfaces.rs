//! (B) The front ends of each kind of item: a removal wherever the kind is added, the removals
//! that are deferred, and the list writes of the registry that are items or set values.

use alloc::collections::{BTreeMap, BTreeSet};
use std::{fs, path::Path};

use kcc_domain::registry;
use serde_json::Value;

use crate::{
    capture::TestResult,
    item_ops::{ITEMS, WIDTH},
    table, variants,
};

/// The registry operations that are set on an item or a router rather than created, each with
/// the reason: `<DomainId>/<op> | <reason>`.
const SET_OPS: &str = include_str!("set_ops.txt");

/// The front ends of a row: `(name, add, remove)`.
fn surfaces<'row>(fields: &[&'row str]) -> Vec<(&'static str, &'row str, &'row str)> {
    let at = |index: usize| fields.get(index).copied().unwrap_or_default();
    vec![
        ("web", at(3), at(4)),
        ("cli", at(5), at(6)),
        ("mcp", at(7), at(8)),
    ]
}

/// The problems of the front-end cells of `rows`: a removal that is `MISSING`, and a front end
/// that adds a kind (its add cell is not `-`) with no removal (`-`).
fn surface_problems(rows: &[Vec<&str>]) -> Vec<String> {
    let mut found = Vec::new();
    for fields in rows {
        let kind = fields.first().copied().unwrap_or_default();
        for (surface, add, remove) in surfaces(fields) {
            if remove == "MISSING" {
                found.push(format!("{kind}: no {surface} remove"));
            } else if add != "-" && remove == "-" {
                found.push(format!("{kind}: {surface} adds it and offers no remove"));
            } else {
                tracing::trace!(kind, surface, "front end agrees");
            }
        }
    }
    found
}

/// Todo 36: every front end that adds a kind of item removes it, or says why not.
#[test]
fn every_front_end_that_adds_an_item_removes_it() -> TestResult {
    let problems = surface_problems(&table::rows(ITEMS, WIDTH)?);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("front ends without a removal:\n{}", problems.join("\n")).into())
    }
}

/// The removals the table defers: `<kind> <surface>`, each a defect carried to a later change.
const DEFERRED: &[&str] = &[
    "Crypto map cli",
    "Crypto map domain",
    "Crypto map mcp",
    "DNS filter profile cli",
    "DNS filter profile domain",
    "DNS filter profile mcp",
    "DNS filter profile web",
    "IKE policy cli",
    "IKE policy domain",
    "IKE policy mcp",
    "IKE proposal cli",
    "IKE proposal domain",
    "IKE proposal mcp",
    "IPsec profile cli",
    "IPsec profile domain",
    "IPsec profile mcp",
    "IPsec transform set cli",
    "IPsec transform set domain",
    "IPsec transform set mcp",
    "KeenDNS proxy entry web",
    "Schedule action web",
    "WireGuard allowed address cli",
    "WireGuard allowed address domain",
    "WireGuard allowed address mcp",
    "WireGuard allowed address web",
];

/// Todo 36: the removals the table defers are the ones this list names, so a new deferral
/// is a visible change.
#[test]
fn deferred_removals_are_the_listed_ones() -> TestResult {
    let mut found = Vec::new();
    for fields in table::rows(ITEMS, WIDTH)? {
        let kind = fields.first().copied().unwrap_or_default();
        for (surface, _add, remove) in surfaces(&fields) {
            if remove.starts_with("DEFERRED: ") {
                found.push(format!("{kind} {surface}"));
            }
        }
        if fields
            .get(2)
            .is_some_and(|cell| cell.starts_with("DEFERRED: "))
        {
            found.push(format!("{kind} domain"));
        }
    }
    found.sort();
    let mut listed: Vec<String> = DEFERRED.iter().map(|row| (*row).to_owned()).collect();
    listed.sort();
    if found == listed {
        Ok(())
    } else {
        Err(format!("deferred removals: {found:?}, listed: {listed:?}").into())
    }
}

/// The registry write operations whose catalog command is a list kept with `no` (a
/// `multiple_input` command with a `no` form): `<DomainId>/<op>`.
fn list_operations() -> TestResult<BTreeSet<String>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalog/5.1");
    let mut lists = BTreeMap::new();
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
            if let Some(name) = command.get("path").and_then(Value::as_str) {
                let _previous: Option<bool> =
                    lists.insert(name.to_owned(), flag("multiple_input") && flag("prefix_no"));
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
        .filter(|(_, path)| lists.get(path).copied().unwrap_or(false))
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

/// Todo 36: every registry write that keeps a list on the router is an item kind or a set value.
///
/// An item kind is in the item table, so its removal is checked; a set value is in `set_ops.txt`
/// with its reason. A list write that appears in neither fails here.
#[test]
fn every_list_write_is_an_item_kind_or_a_set_value() -> TestResult {
    let lists = list_operations()?;
    let named = named_operations()?;
    let set: BTreeMap<&str, &str> = table::rows(SET_OPS, 2)?
        .into_iter()
        .filter_map(|fields| Some((*fields.first()?, *fields.get(1)?)))
        .collect();
    let mut problems = Vec::new();
    for operation in &lists {
        if !named.contains(operation) && !set.contains_key(operation.as_str()) {
            problems.push(format!(
                "{operation}: a list kept on the router, in neither item_ops.txt nor set_ops.txt"
            ));
        }
    }
    for operation in set.keys() {
        if !lists.contains(*operation) {
            problems.push(format!("{operation}: set_ops.txt names no list write"));
        } else if named.contains(*operation) {
            problems.push(format!("{operation}: both an item kind and a set value"));
        } else {
            tracing::trace!(operation, "a set value");
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("list writes:\n{}", problems.join("\n")).into())
    }
}

/// Todo 36: a front end that adds a kind with no removal, and a removal that is `MISSING`,
/// are each one problem.
#[test]
fn front_end_problems_name_adds_without_removals() {
    let rows = vec![
        vec![
            "Kept",
            "-",
            "-",
            "r/a/new",
            "r/a/remove",
            "a add",
            "a remove",
            "t:o",
            "t:o+remove",
        ],
        vec![
            "Web gap", "-", "-", "r/b/new", "-", "b add", "b remove", "-", "-",
        ],
        vec!["Missing", "-", "-", "-", "MISSING", "-", "-", "-", "-"],
        vec![
            "Said",
            "-",
            "-",
            "r/c/new",
            "DEFERRED: no row",
            "-",
            "-",
            "-",
            "-",
        ],
    ];

    assert_eq!(
        surface_problems(&rows),
        [
            "Web gap: web adds it and offers no remove",
            "Missing: no web remove"
        ]
    );
}
