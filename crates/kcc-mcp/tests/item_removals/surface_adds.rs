//! The operations of the MCP tools that are not read-only are named by the item table.
//!
//! Each is a cell of the item table, an operation the registry backs (the registry's own check
//! names its adds) or a row of `item_exceptions.txt`, so a tool cannot start adding something
//! the table never names.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_domain::registry;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use crate::lab::{Lab, TestResult, admin};

/// The item table of the domain suite: the last two columns are the MCP's.
const ITEMS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_ops.txt");

/// The adds the item table does not name, each with the reason and its removal.
const EXCEPTIONS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_exceptions.txt");

/// The `<tool>:<op>` cells of the item table's MCP columns, the removing member dropped.
fn cells() -> BTreeSet<String> {
    ITEMS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(|line| line.split(" |").map(str::trim).skip(7).take(2))
        .filter(|cell| !cell.starts_with("UNMODELED: ") && !cell.starts_with("DEFERRED: "))
        .map(|cell| {
            cell.split_once('+')
                .map_or(cell, |(head, _member)| head)
                .to_owned()
        })
        .collect()
}

/// The `mcp` rows of the exceptions: name and reason.
fn exceptions() -> BTreeMap<&'static str, &'static str> {
    EXCEPTIONS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.splitn(3, " | ");
            let (surface, name, reason) = (fields.next()?, fields.next()?, fields.next()?);
            (surface == "mcp").then_some((name, reason))
        })
        .collect()
}

/// The `<tool>:<op>` of every operation the registry has under the domain a write tool is named
/// after (`kcc_vpn_clients_write` is `VpnClients`).
fn backed() -> BTreeSet<String> {
    registry()
        .iter()
        .flat_map(|domain| {
            let tool = format!("{:?}", domain.id).to_lowercase();
            domain
                .write_ops
                .iter()
                .map(move |op| format!("{tool}:{}", op.name))
        })
        .collect()
}

/// Whether `leaf`, a `<tool>:<op>`, is an operation the registry backs.
fn is_backed(leaf: &str, backed: &BTreeSet<String>) -> bool {
    let Some((tool, op)) = leaf.split_once(':') else {
        return false;
    };
    let domain = tool
        .strip_prefix("kcc_")
        .and_then(|name| name.strip_suffix("_write"))
        .map(|name| name.replace('_', ""));
    domain.is_some_and(|name| backed.contains(&format!("{name}:{op}")))
}

/// The leaves of the tools that are not read-only: `<tool>:<op>` for each op of the tool's
/// `op` enum, else the tool itself.
async fn leaves(lab: &Lab) -> TestResult<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    for tool in lab.client.list_all_tools().await? {
        if tool
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.read_only_hint)
            == Some(true)
        {
            continue;
        }
        let schema = Value::Object((*tool.input_schema).clone());
        let ops: Vec<&str> = schema
            .pointer("/properties/op/enum")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if ops.is_empty() {
            found.extend([tool.name.to_string()]);
        }
        found.extend(ops.iter().map(|op| format!("{}:{op}", tool.name)));
    }
    Ok(found)
}

/// The problems of the MCP leaves `found` against the table, the registry and the exceptions.
fn problems(found: &BTreeSet<String>) -> Vec<String> {
    let (cells, backed, rows) = (cells(), backed(), exceptions());
    let mut wrong = Vec::new();
    for leaf in found {
        let named = cells.contains(leaf) || is_backed(leaf, &backed);
        if !named && !rows.contains_key(leaf.as_str()) {
            wrong.push(format!(
                "{leaf}: in neither item_ops.txt, the registry nor item_exceptions.txt"
            ));
        }
    }
    for (name, reason) in &rows {
        if !found.contains(*name) {
            wrong.push(format!("{name}: item_exceptions.txt names no such leaf"));
        } else if cells.contains(*name) || is_backed(name, &backed) {
            wrong.push(format!(
                "{name}: named elsewhere and in item_exceptions.txt"
            ));
        } else if let Some(target) = reason
            .strip_prefix("REMOVED-BY ")
            .and_then(|rest| rest.split_once(": "))
            .map(|(target, _reason)| target)
            && !found.contains(target)
        {
            wrong.push(format!("{name}: removed by {target}, which is no leaf"));
        } else {
            tracing::trace!(name, "an exception that holds");
        }
    }
    wrong
}

/// Todo 36: every operation of every tool that is not read-only is in the item table, backed by
/// the registry, or an exception with its reason.
#[tokio::test]
#[expect(
    clippy::significant_drop_tightening,
    reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
)]
async fn every_mcp_operation_is_a_table_cell_a_registry_op_or_an_exception() -> TestResult {
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
    let found = leaves(&lab).await?;
    lab.stop().await?;

    let wrong = problems(&found);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}
