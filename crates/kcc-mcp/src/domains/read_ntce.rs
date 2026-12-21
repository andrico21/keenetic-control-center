//! The `ntce` reads of `kcc_ntce_read`: the configuration, the counters, the keyword filter and one
//! page of a table.

use kcc_domain::{RouterCtx, ntce};
use serde_json::Value;

use super::read::json;
use crate::McpFailure;

/// The operations of `kcc_ntce_read`.
pub(super) const OPS: &[&str] = &[
    "configuration",
    "status",
    "applications",
    "groups",
    "groupsets",
    "attributes",
    "oses",
    "hosts",
    "keyword_filter",
];

/// The reference table `op` names, when it is one.
fn table_of(op: &str) -> Option<ntce::browse::Table> {
    ntce::browse::Table::ALL
        .into_iter()
        .find(|table| table.word() == op)
}

/// The `ntce` reads: the configuration, the counters, a reference table page and a traffic page.
///
/// A page holds at most the rows the domain allows, read from row `start`, so a large table
/// never becomes one answer.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn read(
    ctx: &RouterCtx,
    op: &str,
    limit: Option<u16>,
    start: usize,
) -> Result<Value, McpFailure> {
    let size = usize::from(limit.unwrap_or(50));
    match (op, table_of(op)) {
        ("configuration", _) => json(ntce::read_configuration(ctx).await),
        ("status", _) => json(ntce::read_status(ctx).await),
        ("keyword_filter", _) => json(ntce::keyword::read_configuration(ctx).await),
        ("hosts", _) => json(ntce::read_hosts(ctx, ntce::browse::Page::hosts(start, size)).await),
        (_, Some(table)) => {
            json(ntce::read_table(ctx, table, ntce::browse::Page::new(start, size)).await)
        }
        (_, None) => Err(McpFailure::InvalidArguments),
    }
}
