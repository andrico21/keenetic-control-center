//! The update channels the router offers: `components list-sandboxes`.
//!
//! ASSUMED, not captured: no run read the command, and the catalog types it as an action, a
//! write-class command that the standing live protocol does not send. It is sent as a change,
//! through the change workflow (validated against the catalog, permission-checked, leased and
//! audited, like `ndns get-update`), never as a read. Its answer is not known either, so the
//! channels are the words of the answer, whatever its shape (text, rows, a name-keyed object),
//! that the catalog accepts as an update channel.

use alloc::vec;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_rci::RciBody;
use serde_json::{Value, json};

use crate::{DomainError, Result, RouterCtx, planning::validate};

/// The catalog command that lists the update channels.
const PATH: &str = "components list-sandboxes";

/// Whether the selected catalog has the command: one that lacks it can only be offered the
/// catalog's own channel words.
#[inline]
#[must_use]
pub fn known(router: &RouterCtx) -> bool {
    router.catalog.lookup(PATH).is_some()
}

/// Asks the router for its update channels and returns those of `words` that its answer
/// names, spelled as `words` spell them, in the order the answer names them, once each.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] before any request when the selected catalog lacks
/// the command, and [`DomainError::Workflow`] when the workflow refuses it (permission, a
/// router that changed since the change set began, a backup) or the router rejects it.
// NOT cancel-safe: dropped after the request is sent, the router has run a command whose
// answer nobody read; nothing else changes.
#[inline]
pub async fn offered(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    words: &[String],
) -> Result<Vec<String>> {
    let validated = validate(router, PATH, &json!({}))?;
    let request = CliChangeRequest::terminal(
        vec![ValidatedCli::new(PATH.to_owned(), validated)?],
        Permission::Write,
        json!({"operation": PATH}),
    );
    let result = changes
        .apply_cli(request)
        .await
        .map_err(DomainError::Workflow)?;
    let mut texts = Vec::new();
    for body in &result.responses {
        match body {
            RciBody::Json(response) => strings(&response.value, &mut texts),
            RciBody::Text(text) => texts.push(text.as_str()),
            _ => {}
        }
    }
    let mut found: Vec<String> = Vec::new();
    for token in texts.into_iter().flat_map(|text| {
        text.split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        })
    }) {
        if let Some(word) = words.iter().find(|word| word.eq_ignore_ascii_case(token))
            && !found.contains(word)
        {
            found.push(word.clone());
        }
    }
    Ok(found)
}

/// Every member name and every text in `value`, in document order.
fn strings<'value>(value: &'value Value, into: &mut Vec<&'value str>) {
    match value {
        Value::String(text) => into.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, into)),
        Value::Object(members) => {
            for (name, member) in members {
                into.push(name);
                strings(member, into);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}
