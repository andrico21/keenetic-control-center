//! Mesh member answers in the shape KN-1811 on 5.1.10 reports.

use serde_json::{Value, json};

use super::{append_rows, empty_object, matching};

/// The `show mws member` answer: the fixture rows, then one row per acquired candidate,
/// or `{}` when there is no member, the answer of a router without extenders.
pub(super) fn members(command_lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let rows = append_rows(
        fixture,
        Value::Array(
            matching(command_lines, &["mws", "acquire"])
                .filter_map(|words| words.first())
                .map(|candidate| acquired(candidate))
                .collect(),
        ),
    );
    let removed: Vec<&String> = matching(command_lines, &["mws", "removed-member"])
        .filter_map(|words| words.first())
        .collect();
    let kept = match rows {
        Value::Array(listed) => Value::Array(
            listed
                .into_iter()
                .filter(|row| {
                    !["cid", "id"].into_iter().any(|key| {
                        row.get(key)
                            .and_then(Value::as_str)
                            .is_some_and(|id| removed.iter().any(|gone| *gone == id))
                    })
                })
                .collect(),
        ),
        other @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Object(_)) => other,
    };
    if kept.as_array().is_some_and(Vec::is_empty) {
        empty_object()
    } else {
        kept
    }
}

/// One acquired member with the captured member keys and no `online`.
///
/// The router is assumed to list an acquired candidate under its `cid`; what
/// `mws acquire` takes as its candidate is not captured.
fn acquired(candidate: &str) -> Value {
    json!({
        "cid": candidate,
        "known-host": candidate,
        "mac": "02:00:00:00:20:02",
        "model": "model-1",
        "hw_id": "model-1",
        "mode": "extender",
        "ip": "192.0.2.21",
        "fw": "5.1.10",
        "associations": 0_u32,
        "internet-available": true,
        "cloud-agent-state": "ACTIVE",
    })
}
