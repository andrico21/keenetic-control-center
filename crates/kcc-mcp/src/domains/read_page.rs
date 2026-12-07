//! Paging of the curated read results by `cursor` and `limit`.

use serde_json::{Map, Value, json};

use crate::{
    McpFailure,
    support::validate::{paginate, parse_cursor},
};

/// The `{op, value}` result of one read, paged when the call gives `cursor` or `limit`.
///
/// Without `cursor` and `limit` it is the whole answer. With either, a list `value` keeps the page from `cursor` (at most `limit`
/// items, 50 by default) and the result adds the list's `total` and, while items follow,
/// `next_cursor`; a page that holds `rows` (a `sessions` page, a `conntrack_*` page, an `ntce`
/// table page), already read from its offset, keeps at most `limit` rows and adds `next_cursor`
/// while rows of the table follow. Any other answer is whole.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(super) fn paged(
    op: &str,
    value: Value,
    cursor: Option<&str>,
    limit: Option<u16>,
) -> Result<Value, McpFailure> {
    if cursor.is_none() && limit.is_none() {
        return Ok(json!({ "op": op, "value": value }));
    }
    match value {
        Value::Array(mut items) => {
            let offset = parse_cursor(cursor)?;
            let total = items.len();
            paginate(&mut items, cursor, limit)?;
            let next = offset.saturating_add(items.len());
            let mut result = json!({ "op": op, "value": items, "total": total });
            following(&mut result, next, total);
            Ok(result)
        }
        Value::Object(mut page) if page.contains_key("rows") => {
            let (offset, total) = (count(&page, "offset"), count(&page, "total"));
            let kept = if let Some(Value::Array(rows)) = page.get_mut("rows") {
                paginate(rows, None, limit)?;
                rows.len()
            } else {
                0
            };
            let mut result = json!({ "op": op, "value": page });
            following(&mut result, offset.saturating_add(kept), total);
            Ok(result)
        }
        other @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Object(_)) => Ok(json!({ "op": op, "value": other })),
    }
}

/// The count `page` reports as `name`; 0 when absent.
fn count(page: &Map<String, Value>, name: &str) -> usize {
    page.get(name)
        .and_then(Value::as_u64)
        .and_then(|number| usize::try_from(number).ok())
        .unwrap_or(0)
}

/// Adds `next_cursor` to `result` when items from `next` on remain of `total`.
fn following(result: &mut Value, next: usize, total: usize) {
    if next < total
        && let Value::Object(members) = result
    {
        drop(members.insert("next_cursor".to_owned(), json!(next.to_string())));
    }
}
