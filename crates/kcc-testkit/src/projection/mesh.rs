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
    if rows.as_array().is_some_and(Vec::is_empty) {
        empty_object()
    } else {
        rows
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
