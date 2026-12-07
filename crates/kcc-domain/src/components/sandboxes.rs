//! The update channels the router offers: `components list-sandboxes`.
//!
//! ASSUMED, not captured: no run read the command, and the catalog types it as an action
//! (a POST), so the standing live protocol does not send it. The answer is read as the rows
//! the router already uses for a mesh member's `fw-update-sandboxes` (`{name, version}`):
//! a list of rows, a name-keyed object of rows, or either one under a single wrapper
//! member. A router whose catalog lacks the command is refused before any request.

use kcc_catalog::ValidationIssue;
use kcc_rci::{RciPath, decode_value};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{DomainError, Result, RouterCtx, decode, lenient};

/// One update channel (sandbox) the router offers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Sandbox {
    /// The channel name, such as `stable`.
    #[serde(deserialize_with = "lenient::text")]
    pub name: String,
    /// The firmware version the channel carries, when the router says.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub version: Option<String>,
}

/// The rows of an answer: the rows themselves, or the name-keyed object of rows under a
/// single wrapper member.
fn shaped(answer: &Value) -> Value {
    let inner = match answer {
        Value::Object(members) if members.len() == 1 => members
            .values()
            .next()
            .filter(|member| {
                member
                    .as_object()
                    .is_some_and(|keyed| !keyed.is_empty() && keyed.values().all(Value::is_object))
            })
            .unwrap_or(answer),
        Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Array(_)
        | Value::Object(_) => answer,
    };
    lenient::keyed_rows(&lenient::listed(inner), "name")
}

/// Reads the update channels the router offers.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] before any request when the selected catalog lacks
/// the command, [`DomainError::Rci`] when the request fails and
/// [`DomainError::UnreadableAnswer`] when the answer is not rows of channels.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one request that changes nothing.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Sandbox>> {
    const PATH: &str = "components list-sandboxes";
    if router.catalog.lookup(PATH).is_none() {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: PATH.to_owned(),
            }],
        });
    }
    let path = RciPath::from_segments(["components", "list-sandboxes"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let answer = router.client.post(&path, &json!({})).await?;
    decode::body_with(
        router.client.log_id(),
        "components list-sandboxes",
        &answer,
        |resource, value| decode_value(resource, &shaped(value)),
    )
}
