//! The sanitized request log: one record per request, with every root parser line on it.

use axum::extract::Request;
use serde_json::Value;

use super::{Shared, lock};
use crate::RequestRecord;

/// Command fields whose value is a secret; a parser line holding one is logged as `None`.
const SECRET_MARKERS: [&str; 10] = [
    " password ",
    "private-key",
    "preshared-key",
    "wpa-psk",
    "xauth-password",
    "obfs-key",
    "ike key",
    " wpa psk ",
    " iapp key ",
    " tunnel destination ",
];

/// Whether `line` carries a secret.
///
/// It does when it holds a marker word, names the server of a connection
/// (`interface <name> peer <server>`), or is a booking whose fifth word is a hexadecimal
/// transfer code (the access modes `auto`, `cloud` and `direct` are not).
fn holds_secret(line: &str) -> bool {
    SECRET_MARKERS.iter().any(|marker| line.contains(marker))
        || (line.starts_with("interface ") && line.split(' ').nth(2) == Some("peer"))
        || line
            .strip_prefix("ndns book-name ")
            .and_then(|rest| rest.split(' ').nth(2))
            .is_some_and(|word| {
                let digits = word.trim_matches('"');
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
}

/// Position of a request's record in the log, carried as a request extension so the
/// handler attaches parser lines to its own request even when requests overlap.
#[derive(Clone, Copy, Debug)]
pub(super) struct RecordIndex(usize);

/// Logs method, path and sorted query pairs of `request`, never headers or bodies.
pub(super) fn push(shared: &Shared, request: &Request) -> RecordIndex {
    let mut query: Vec<(String, String)> = request
        .uri()
        .query()
        .into_iter()
        .flat_map(|value| value.split('&'))
        .map(|pair| {
            pair.split_once('=').map_or_else(
                || (pair.to_owned(), String::new()),
                |(key, value)| (key.to_owned(), value.to_owned()),
            )
        })
        .collect();
    query.sort();
    let index = {
        let mut log = lock(&shared.request_log);
        log.push(RequestRecord {
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            query,
            commands: Vec::new(),
            help: Vec::new(),
            shows: Vec::new(),
        });
        log.len().saturating_sub(1)
    };
    let _previous: usize = shared.logged.send_replace(index.saturating_add(1));
    RecordIndex(index)
}

/// Attaches every root `parse` line of `body` (one object or a batch array) to the record
/// at `index` in body order, each secret-bearing line as `None`.
pub(super) fn record_commands(shared: &Shared, RecordIndex(index): RecordIndex, body: &Value) {
    let lines = body_items(body)
        .into_iter()
        .filter_map(|item| item.get("parse").and_then(Value::as_str))
        .map(|line| (!holds_secret(line)).then(|| line.to_owned()));
    let prefixes = body_items(body)
        .into_iter()
        .filter_map(|item| item.get("help").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let shows = body_items(body)
        .into_iter()
        .filter_map(|item| item.get("show"))
        .map(show_words)
        .collect::<Vec<_>>();
    if let Some(record) = lock(&shared.request_log).get_mut(index) {
        record.commands.extend(lines);
        record.help.extend(prefixes);
        record.shows.extend(shows);
    }
}

/// The words of a nested `show` command and the object below them: the path descends while
/// an object holds one member that is itself an object.
fn show_words(mut node: &Value) -> (String, Value) {
    let mut words = vec!["show".to_owned()];
    while let Value::Object(members) = node
        && members.len() == 1
        && let Some((word, inner)) = members.iter().next()
        && inner.is_object()
    {
        words.push(word.clone());
        node = inner;
    }
    (words.join(" "), node.clone())
}

/// The items of a root body: the elements of a batch, or the object itself.
fn body_items(body: &Value) -> Vec<&Value> {
    body.as_array()
        .map_or_else(|| vec![body], |items| items.iter().collect())
}

/// Attaches to the record at `index` what a background tool was asked to do.
///
/// The line is the path's words, then `<key> <value>` for each scalar member of `body` in
/// key order (`tools ping count 2 host <address>`); one with a secret-bearing field is
/// logged as `None`.
pub(super) fn record_tool(
    shared: &Shared,
    RecordIndex(index): RecordIndex,
    path: &str,
    body: &Value,
) {
    let mut line = path.replace('/', " ");
    for (key, member) in body.as_object().into_iter().flatten() {
        let text = match member {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            Value::Bool(flag) => flag.to_string(),
            Value::Null | Value::Array(_) | Value::Object(_) => continue,
        };
        line.push(' ');
        line.push_str(key);
        line.push(' ');
        line.push_str(&text);
    }
    let secret = holds_secret(&line);
    if let Some(record) = lock(&shared.request_log).get_mut(index) {
        record.commands.push((!secret).then_some(line));
    }
}
