//! (B) The front ends of each kind of item: a removal wherever the kind is added, and the
//! removals that are deferred.

use crate::{
    capture::TestResult,
    item_exceptions,
    item_ops::{ITEMS, WIDTH},
    table,
};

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
    "WireGuard allowed address mcp",
    "kcc_backup_create mcp",
    "Mesh/acquire registry",
    "user add cli",
];

/// Todo 36: the removals the table and the exceptions defer are the ones this list names (the
/// exceptions as `<name> <surface>`), so a new deferral is a visible change.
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
    found.extend(item_exceptions::deferred()?);
    found.sort();
    let mut listed: Vec<String> = DEFERRED.iter().map(|row| (*row).to_owned()).collect();
    listed.sort();
    if found == listed {
        Ok(())
    } else {
        Err(format!("deferred removals: {found:?}, listed: {listed:?}").into())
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
