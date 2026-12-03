//! The leaves of the CLI command tree that add are named by the item table.
//!
//! A leaf whose name adds something is a cell of the item table, a command the registry coverage
//! names (the registry's own check names its adds) or a row of `item_exceptions.txt`, so a
//! subcommand cannot start adding something the table never names.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};

use clap::CommandFactory as _;
use kcc::cli::args::Cli;

use crate::exposed::EXPOSED;

/// The item table of the domain suite: the CLI cells are the sixth and seventh column.
const ITEMS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_ops.txt");

/// The adds the item table does not name, each with the reason and its removal.
const EXCEPTIONS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_exceptions.txt");

/// The last words of the commands that create something.
const CREATING: [&str; 6] = ["add", "create", "capture", "install", "bootstrap", "init"];

/// Every leaf of the clap tree, as the words after `kcc`.
fn leaves() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut pending = vec![(String::new(), Cli::command())];
    while let Some((prefix, command)) = pending.pop() {
        let mut leaf = true;
        for sub in command.get_subcommands() {
            leaf = false;
            let path = if prefix.is_empty() {
                sub.get_name().to_owned()
            } else {
                format!("{prefix} {}", sub.get_name())
            };
            pending.push((path, sub.clone()));
        }
        if leaf && !prefix.is_empty() {
            found.extend([prefix]);
        }
    }
    found
}

/// The commands the item table's CLI cells name, a `--flag` after the path dropped.
fn cells() -> BTreeSet<String> {
    ITEMS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(|line| line.split(" |").map(str::trim).skip(5).take(2))
        .filter(|cell| *cell != "-")
        .filter(|cell| !cell.starts_with("UNMODELED: ") && !cell.starts_with("DEFERRED: "))
        .map(|cell| {
            cell.split_whitespace()
                .take_while(|word| !word.starts_with("--"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// The `cli` rows of the exceptions: name and reason.
fn exceptions() -> BTreeMap<&'static str, &'static str> {
    EXCEPTIONS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.splitn(3, " | ");
            let (surface, name, reason) = (fields.next()?, fields.next()?, fields.next()?);
            (surface == "cli").then_some((name, reason))
        })
        .collect()
}

/// Whether the name of `leaf` says it creates something.
fn adds(leaf: &str) -> bool {
    leaf.rsplit(' ')
        .next()
        .is_some_and(|last| CREATING.contains(&last))
}

/// The problems of the leaves `found` against the table, the registry coverage and the
/// exceptions.
fn problems(found: &BTreeSet<String>) -> Vec<String> {
    let (cells, rows) = (cells(), exceptions());
    let exposed: BTreeSet<&str> = EXPOSED.iter().map(|row| row.command).collect();
    let named = |leaf: &str| cells.contains(leaf) || exposed.contains(leaf);
    let mut wrong = Vec::new();
    for leaf in found {
        if adds(leaf) && !named(leaf) && !rows.contains_key(leaf.as_str()) {
            wrong.push(format!(
                "kcc {leaf}: adds, in neither item_ops.txt, the registry coverage nor item_exceptions.txt"
            ));
        }
    }
    for (name, reason) in &rows {
        if !found.contains(*name) {
            wrong.push(format!(
                "kcc {name}: item_exceptions.txt names no such command"
            ));
        } else if named(name) || !adds(name) {
            wrong.push(format!(
                "kcc {name}: named elsewhere, or does not add, and in item_exceptions.txt"
            ));
        } else if let Some(target) = reason
            .strip_prefix("REMOVED-BY ")
            .and_then(|rest| rest.split_once(": "))
            .map(|(target, _reason)| target)
            && !found.contains(target)
        {
            wrong.push(format!(
                "kcc {name}: removed by `kcc {target}`, which is no command"
            ));
        } else {
            tracing::trace!(name, "an exception that holds");
        }
    }
    wrong
}

/// Todo 36: every leaf of the command tree whose name adds is in the item table, covered by the
/// registry or an exception with its reason.
#[test]
fn every_cli_leaf_that_adds_is_a_table_cell_a_registry_command_or_an_exception() {
    let wrong = problems(&leaves());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
