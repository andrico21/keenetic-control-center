//! The incoming call filter operations of `kcc_nvox_write`: adding, editing and removing one
//! number of the blocked or the allowed list of a SIP line.
//!
//! The list is the member `option` (`blacklist` or `whitelist`), the line the member `item` and the
//! numbers the member `values`: one for an addition and a removal, the old and the new for an
//! edit. The domain planner bounds each number; a number is never part of an error.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    nvox::{
        self,
        call_filter::{EntryChange, FilterList, Number},
    },
};

use super::super::common::text;
use crate::McpFailure;

/// The operations of the filter.
pub(super) const OPS: &[&str] = &["filter_add", "filter_remove", "filter_edit"];

/// The change of `op` for the numbers `values`.
///
/// # Errors
///
/// Returns an `McpFailure` for an operation the filter does not have or a wrong count of numbers; a
/// number outside the grammar is the inner result.
fn change(op: &str, values: &[String]) -> Result<Result<EntryChange, DomainError>, McpFailure> {
    Ok(match (op, values) {
        ("filter_add", [number]) => Number::parse(number).map(EntryChange::Add),
        ("filter_remove", [number]) => Number::parse(number).map(EntryChange::Remove),
        ("filter_edit", [old, new]) => Number::parse(old).and_then(|from| {
            Ok(EntryChange::Replace {
                from,
                to: Number::parse(new)?,
            })
        }),
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Plans the filter operation `op` on the list `option` of the SIP line `item`.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; a refusal of the domain is the
/// inner result.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn plan(
    ctx: &RouterCtx,
    op: &str,
    (option, item, numbers): (Option<&str>, Option<&str>, Option<Vec<String>>),
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let list = FilterList::from_word(text(option)?).ok_or(McpFailure::InvalidArguments)?;
    let line = text(item)?;
    let given = numbers.ok_or(McpFailure::InvalidArguments)?;
    Ok(match change(op, &given)? {
        Ok(entry) => nvox::plan_filter_entry(ctx, line, list, &entry).await,
        Err(refused) => Err(refused),
    })
}
