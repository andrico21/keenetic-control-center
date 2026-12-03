//! (B) The operations on each kind of item: add and remove on the domain and on each front end,
//! or a reason none is offered.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_domain::registry;

use crate::{capture::TestResult, table, variants};

/// The item-kind table: `<item kind> | <add> | <remove> | <web add> | <web remove> | <cli add> |
/// <cli remove> | <mcp add> | <mcp remove>`.
pub(crate) const ITEMS: &str = include_str!("item_ops.txt");

/// The columns of the item table.
pub(crate) const WIDTH: usize = 9;

/// Every registry write operation, as `DomainId/op`.
pub(crate) fn writes() -> BTreeSet<String> {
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

/// Whether `cell` says no operation is offered: `MISSING`, an `UNMODELED:` reason or a
/// `DEFERRED:` one.
fn is_none(cell: &str) -> bool {
    cell == "MISSING" || cell.starts_with("UNMODELED: ") || cell.starts_with("DEFERRED: ")
}

/// The problem of naming `operation`: a variant or a registry write that does not exist.
fn unknown(
    operation: &str,
    variants_found: &BTreeSet<String>,
    writes_found: &BTreeSet<String>,
) -> Option<String> {
    if is_none(operation) {
        return None;
    }
    if let Some(name) = operation.strip_prefix("op:") {
        return (!writes_found.contains(name))
            .then(|| format!("{operation}: no such registry write"));
    }
    let key = operation.replace("::", "/");
    (!variants_found.contains(&key)).then(|| format!("{operation}: no such change variant"))
}

/// The Web table pages: `<path> | <source> | <item kinds> | <remove>`; the kinds of a page are
/// the ones whose removal the check owes.
const PAGES: &str = include_str!("../../../kcc-web/tests/real_config_pages/pages.txt");

/// One row of the item table: the add and the remove column.
type Operations = (&'static str, &'static str);

/// The item table by kind.
fn items() -> TestResult<BTreeMap<&'static str, Operations>> {
    Ok(table::rows(ITEMS, WIDTH)?
        .into_iter()
        .map(|fields| {
            let at = |index: usize| fields.get(index).copied().unwrap_or_default();
            (at(0), (at(1), at(2)))
        })
        .collect())
}

/// Every item kind a page names with its page and what the page says about removal:
/// `(page, kind, remove)`; a table that is the router's own runtime state names none.
fn page_kinds() -> TestResult<Vec<(&'static str, &'static str, &'static str)>> {
    Ok(table::rows(PAGES, 4)?
        .into_iter()
        .flat_map(|fields| {
            let at = |index: usize| fields.get(index).copied().unwrap_or_default();
            let (page, remove) = (at(0), at(3));
            at(2)
                .split("; ")
                .filter(|kind| *kind != "-")
                .map(|kind| (page, kind, remove))
                .collect::<Vec<_>>()
        })
        .collect())
}

/// The problems of the item kinds the pages name against the item table.
///
/// A kind with no row, a remove the table lacks (`MISSING`), a page whose rows offer a remove
/// cell for a kind with no operation behind it, a kind with a remove operation whose page
/// offers none, and a `MISSING` operation of a kind no page names.
fn problems(pages: &[(&str, &str, &str)], items: &BTreeMap<&str, Operations>) -> Vec<String> {
    let mut found = Vec::new();
    for (page, kind, remove) in pages {
        let Some((_, removal)) = items.get(kind) else {
            found.push(format!(
                "{page}: item kind {kind} has no row in item_ops.txt"
            ));
            continue;
        };
        let has_operation = !is_none(removal);
        if *removal == "MISSING" {
            found.push(format!("{kind}: no remove operation"));
        } else if remove.starts_with("cell") && !has_operation {
            found.push(format!(
                "{kind}: {page} says each row has a remove cell, item_ops.txt lists no remove operation"
            ));
        } else if remove.starts_with("no remove: ") && has_operation {
            found.push(format!(
                "{kind}: has a remove operation, {page} offers none"
            ));
        } else {
            tracing::trace!(kind, page, "item kind agrees with its page");
        }
    }
    for (kind, (add, removal)) in items {
        if pages.iter().all(|(_, named, _)| named != kind) {
            for (column, operation) in [("add", add), ("remove", removal)] {
                if *operation == "MISSING" {
                    found.push(format!("{kind}: no {column} operation"));
                }
            }
        }
    }
    found
}

/// The item kinds without a remove operation, as the pages and the item table say.
fn missing() -> TestResult<Vec<String>> {
    Ok(problems(&page_kinds()?, &items()?))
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
    let problems: Vec<String> = table::rows(ITEMS, WIDTH)?
        .into_iter()
        .flat_map(|fields| fields.into_iter().skip(1).take(2))
        .filter_map(|operation| unknown(operation, &variants_found, &writes_found))
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("item operation problems:\n{}", problems.join("\n")).into())
    }
}

/// Todo 31, defect fixed by todo 32: every kind of item has a remove operation (or a reason
/// none is owed): the DNS static records, domain lists, their entries and routes included.
#[test]
fn every_item_kind_can_be_removed() -> TestResult {
    let lacking = missing()?;
    if lacking.is_empty() {
        Ok(())
    } else {
        Err(format!("item kinds without an operation:\n{}", lacking.join("\n")).into())
    }
}

/// Todo 31: a page that names a kind with no row, a missing remove, a remove cell with no
/// operation, an operation with no remove cell and a missing operation of a kind no page
/// names are each one problem.
#[test]
fn item_kind_problems_name_unlisted_kinds_and_missing_or_unoffered_removals() {
    let items: BTreeMap<&str, Operations> = [
        ("Kept", ("op:A/add", "op:A/remove")),
        ("Lacking", ("op:B/add", "MISSING")),
        ("Switched", ("op:C/add", "UNMODELED: it is switched")),
        ("Orphan", ("MISSING", "op:D/remove")),
    ]
    .into();
    let pages = [
        ("/page/unlisted", "Planted", "cell"),
        ("/page/lacking", "Lacking", "cell"),
        ("/page/switched", "Switched", "cell"),
        ("/page/kept", "Kept", "no remove: nothing is offered"),
        ("/page/fine", "Kept", "cell"),
    ];

    let found = problems(&pages, &items);

    assert_eq!(
        found,
        [
            "/page/unlisted: item kind Planted has no row in item_ops.txt",
            "Lacking: no remove operation",
            "Switched: /page/switched says each row has a remove cell, item_ops.txt lists no remove operation",
            "Kept: has a remove operation, /page/kept offers none",
            "Orphan: no add operation"
        ]
    );
}
