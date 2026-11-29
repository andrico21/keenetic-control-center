//! The one-shot `show log` read (`once: true`): the newest records at once, no stream.

use alloc::collections::BTreeMap;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use serde_json::{Map, Value};

use super::{Shared, empty, lock};

/// The real-shape fixture of the captured one-shot answer: the log a fake router answers
/// before any record was written to it.
const BOOT_LOG: &str = include_str!("../../fixtures/KN-1811/real-5.1.10/show-log.json");

/// The records of a log nobody wrote to, by record id.
pub(super) fn boot_records() -> BTreeMap<u64, Value> {
    serde_json::from_str::<Value>(BOOT_LOG)
        .ok()
        .and_then(|answer| answer.get("log").and_then(Value::as_object).cloned())
        .into_iter()
        .flatten()
        .filter_map(|(id, record)| Some((id.parse().ok()?, record)))
        .collect()
}

/// The highest record id of the boot log: written records follow it.
pub(super) fn boot_last_id() -> u64 {
    boot_records()
        .last_key_value()
        .map_or(0, |(id, _record)| *id)
}

/// The answer to `show log` with `once: true`.
///
/// In replay mode it is the verbatim `log` fixture. Else the running Entware install logs
/// its next line and the router answers the newest `max_lines` records (the boot log while
/// nothing was written), or text under the install's text fault.
pub(super) fn answer(shared: &Shared, max_lines: usize) -> Response {
    if let Some(verbatim) = shared.replay.verbatim() {
        return match verbatim.get("log") {
            Some(Value::String(text)) => text.clone().into_response(),
            Some(found) => Json(found.clone()).into_response(),
            None => empty(StatusCode::NOT_FOUND),
        };
    }
    let mut installer = lock(&shared.entware_install);
    let mut logs = lock(&shared.logs);
    installer.read(&mut logs, boot_last_id());
    if let Some(text) = installer.text_reply(&logs) {
        return text.into_response();
    }
    drop(installer);
    let written = if logs.is_empty() {
        boot_records()
    } else {
        logs.clone()
    };
    drop(logs);
    let skip = written.len().saturating_sub(max_lines);
    let records: Map<String, Value> = written
        .into_iter()
        .skip(skip)
        .map(|(id, record)| (id.to_string(), record))
        .collect();
    Json(serde_json::json!({ "log": records })).into_response()
}
