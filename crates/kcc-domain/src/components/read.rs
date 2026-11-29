//! The component list and the staged changes as the router reports them.
//!
//! `components list` is a background command: KN-1811 on 5.1.10 answers its POST with
//! `{"continued": true}` and the list on a later `GET` in the same session. The list's
//! `component` member is an object keyed by component name, whose entries carry the
//! installed version as `installed` (absent when the component is not installed), the
//! version the router offers as `version`, `queued` and `group`. Earlier simulators
//! answered a list of named rows with a boolean `installed`; that shape still decodes.
//!
//! The staged changes come from `components preview`. KN-1811 on 5.1.10 answers it with
//! the firmware size only (`{"preview": {"size": ..}}`) when nothing is staged; where it
//! reports staged changes is not captured, so kcc reads them only from top-level `install`
//! and `remove` lists and refuses every other answer instead of reading it as nothing
//! staged.

use core::{result::Result as CoreResult, time::Duration};

use kcc_rci::{DecodeDetail, DecodeProblem, JsonKind, RciBody, RciClient, RciPath, decode_value};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{ComponentState, PendingComponents};
use crate::{DomainError, Result, RouterCtx, decode, lenient};

/// The longest a `components list` read waits for the router's list.
pub(super) const LIST_DEADLINE: Duration = Duration::from_secs(30);

/// How often the list read asks the router for its next answer.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// The member the router's available version moves to, apart from the installed one.
const AVAILABLE: &str = "available-version";

/// Starts `components list` and polls it until the router answers the list, at most
/// `deadline`.
///
/// # Errors
///
/// [`DomainError::Rci`] when a request fails or the deadline passes
/// ([`kcc_rci::RciError::Timeout`]), [`DomainError::InvalidResponse`] for a text answer and
/// [`DomainError::UnreadableAnswer`] when the list does not decode.
// NOT cancel-safe: the command runs in a dedicated router session; dropped mid-way, the
// session's sign-out is left to the handle's drop.
pub(super) async fn list(router: &RouterCtx, deadline: Duration) -> Result<Vec<ComponentState>> {
    let path = RciPath::from_segments(["components", "list"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let handle = router
        .client
        .start(path, &json!({}))
        .await?
        .with_poll_interval(POLL_INTERVAL)
        .with_deadline(deadline);
    let RciBody::Json(answer) = handle.poll(&CancellationToken::new()).await? else {
        return Err(DomainError::InvalidResponse);
    };
    decode::value(
        router.client.log_id(),
        "components list",
        &rows(&answer.value),
    )
}

/// Asks `components preview` for the staged changes.
///
/// Only an answer kcc understands reads: a `status` list without an error, a `preview`
/// that holds nothing but its `size`, and `install` and `remove` lists of names. Any
/// other answer, an empty one included, is refused, so that changes staged where kcc does
/// not read them never read as nothing staged.
///
/// # Errors
///
/// [`DomainError::Rci`] when the request fails, [`DomainError::UnreadableAnswer`] for a
/// text answer or one kcc does not understand (value-free: it names the path, never a
/// member or a value), and [`DomainError::InvalidResponse`] for a body kind kcc does not
/// know.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one request that stages nothing.
pub(super) async fn pending(client: &RciClient) -> Result<PendingComponents> {
    let path = RciPath::from_segments(["components", "preview"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let answer = client.post(&path, &json!({})).await?;
    decode::body_with(
        client.log_id(),
        "components preview",
        &answer,
        |resource, value| {
            understood(resource, value)?;
            decode_value(resource, value)
        },
    )
}

/// Checks that the preview `answer` holds only members kcc understands: `install` and
/// `remove` (typed by the decoder), a `status` list (see [`statuses`]) and a `preview`
/// with only its size (see [`size_only`]).
///
/// # Errors
///
/// The value-free detail of the first member kcc does not understand, or of an empty
/// answer.
fn understood(resource: &str, answer: &Value) -> CoreResult<(), Box<DecodeDetail>> {
    let Value::Object(members) = answer else {
        return Err(mismatch(resource, "$", Some(answer), "an object"));
    };
    if members.is_empty() {
        return Err(DecodeDetail::new(
            resource,
            "$",
            DecodeProblem::Missing {
                field: "preview".to_owned(),
            },
        ));
    }
    for (name, value) in members {
        match name.as_str() {
            "install" | "remove" => {}
            "status" => statuses(resource, value)?,
            "preview" => size_only(resource, value)?,
            _ => return Err(unknown(resource, "$")),
        }
    }
    Ok(())
}

/// Checks that `status` is a list of status objects, none of them an error.
///
/// # Errors
///
/// The value-free detail of a status that is not an object or reports an error.
fn statuses(resource: &str, status: &Value) -> CoreResult<(), Box<DecodeDetail>> {
    let Value::Array(entries) = status else {
        return Err(mismatch(
            resource,
            "$.status",
            Some(status),
            "a status list",
        ));
    };
    for (index, entry) in entries.iter().enumerate() {
        let path = format!("$.status[{index}]");
        let Value::Object(fields) = entry else {
            return Err(mismatch(resource, &path, Some(entry), "a status object"));
        };
        if fields.get("status").and_then(Value::as_str) == Some("error") {
            return Err(DecodeDetail::new(
                resource,
                &path,
                DecodeProblem::Other {
                    category: "error status",
                },
            ));
        }
    }
    Ok(())
}

/// Checks that `preview` holds its `size` and nothing else. The router sends kcc the size
/// as a number; decimal text, as an earlier capture held it, reads too.
///
/// # Errors
///
/// The value-free detail of a missing or mistyped size, or of any other member.
fn size_only(resource: &str, preview: &Value) -> CoreResult<(), Box<DecodeDetail>> {
    let Value::Object(members) = preview else {
        return Err(mismatch(resource, "$.preview", Some(preview), "an object"));
    };
    let size = members.get("size");
    if size.is_none_or(|found| lenient::number(found).is_err()) {
        return Err(mismatch(
            resource,
            "$.preview.size",
            size,
            "a number or decimal text",
        ));
    }
    if members.len() != 1 {
        return Err(unknown(resource, "$.preview"));
    }
    Ok(())
}

/// The detail of `found` at `path`, where kcc expected `expected`.
#[expect(
    clippy::unnecessary_box_returns,
    reason = "the decoder's details are boxed, as `DomainError::UnreadableAnswer` holds them"
)]
fn mismatch(
    resource: &str,
    path: &str,
    found: Option<&Value>,
    expected: &str,
) -> Box<DecodeDetail> {
    DecodeDetail::new(
        resource,
        path,
        DecodeProblem::Mismatch {
            found: JsonKind::of(found),
            expected: expected.to_owned(),
        },
    )
}

/// The detail of a member kcc does not read at `path`; it never names the member.
#[expect(
    clippy::unnecessary_box_returns,
    reason = "the decoder's details are boxed, as `DomainError::UnreadableAnswer` holds them"
)]
fn unknown(resource: &str, path: &str) -> Box<DecodeDetail> {
    DecodeDetail::new(
        resource,
        path,
        DecodeProblem::Other {
            category: "a member kcc does not read",
        },
    )
}

/// The rows of a list answer: the entries of its `component` member as named rows (see
/// [`row`]), or the answer as it came when it has none (the earlier list of rows).
fn rows(answer: &Value) -> Value {
    let Some(component) = answer.get("component") else {
        return answer.clone();
    };
    match lenient::keyed_rows(component, "name") {
        Value::Array(listed) => Value::Array(listed.into_iter().map(row).collect()),
        other @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Object(_)) => other,
    }
}

/// One component entry as a [`ComponentState`] row.
///
/// An `installed` text is the installed version and makes `installed` true, no `installed`
/// member makes it false, and the router's `version` (the version it offers) moves to
/// [`AVAILABLE`]. Any other kind of `installed` is left for the decoder.
fn row(entry: Value) -> Value {
    let Value::Object(mut fields) = entry else {
        return entry;
    };
    if let Some(available) = fields.remove("version") {
        drop(fields.insert(AVAILABLE.to_owned(), available));
    }
    let (installed, version) = match fields.remove("installed") {
        Some(Value::String(version)) => (Value::Bool(true), Some(Value::String(version))),
        Some(other) => (other, None),
        None => (Value::Bool(false), None),
    };
    drop(fields.insert("installed".to_owned(), installed));
    if let Some(text) = version {
        drop(fields.insert("version".to_owned(), text));
    }
    Value::Object(fields)
}
