//! The telephony reads of `kcc_nvox_read`.
//!
//! They are the configuration, the table of options this router offers, the service's state, the
//! incoming call filter of each SIP line, and one page of the call history or the phone book.

use kcc_domain::{
    RouterCtx,
    nvox::{self, rows::Page},
};
use serde_json::Value;

use super::read::json;
use crate::McpFailure;

/// The operations of `kcc_nvox_read`.
pub(super) const OPS: &[&str] = &[
    "configuration",
    "options",
    "status",
    "calls",
    "contacts",
    "call_filter",
];

/// The telephony reads.
///
/// A page of the call history or the phone book holds at most the rows the domain allows, read
/// from row `start`, so a large table never becomes one answer.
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
    let page = Page::new(start, usize::from(limit.unwrap_or(25)));
    match op {
        "configuration" => json(nvox::read_configuration(ctx).await),
        "options" => Ok(Value::Array(
            nvox::spec::all()
                .filter(|spec| spec.offered(&ctx.catalog))
                .map(|spec| spec.view(&ctx.catalog))
                .collect(),
        )),
        "status" => json(nvox::read_live(ctx).await),
        "calls" => json(nvox::read_calls(ctx, page).await),
        "contacts" => json(nvox::read_contacts(ctx, page).await),
        "call_filter" => json(nvox::read_call_filters(ctx).await),
        _ => Err(McpFailure::InvalidArguments),
    }
}
