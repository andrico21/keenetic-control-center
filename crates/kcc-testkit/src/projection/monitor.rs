//! The status of the packet captures: `show monitor capture interface status`.
//!
//! Captured (KN-1811 5.1.10): `monitor.capture.interface.<name>` objects with `id`,
//! `capture-file` and a `statistics` object (`started`, `started-at`, `capture-duration`,
//! `file` and the byte and frame counters). The simulator reports one row per interface that
//! has a capture line; `started` is the `enable` line, and the counters stay zero because no
//! frame is ever captured. Assumed: nothing about when a router drops a row.

use serde_json::{Map, Value, json};

/// The status answer: the fixture's rows, overlaid by one row per interface the lines name.
pub(super) fn shown(lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let mut rows: Map<String, Value> = fixture
        .and_then(|found| found.pointer("/monitor/capture/interface"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for line in lines {
        let [monitor, capture, interface, name, field, ..] = line.as_slice() else {
            continue;
        };
        if monitor != "monitor" || capture != "capture" || interface != "interface" {
            continue;
        }
        let row = rows.entry(name.clone()).or_insert_with(|| {
            json!({
                "id": name,
                "capture-file": "",
                "statistics": {
                    "bytes-captured": 0_u64,
                    "bytes-total": 0_u64,
                    "capture-duration": "00:00:00",
                    "file": "",
                    "frames-captured": 0_u64,
                    "frames-dropped": 0_u64,
                    "frames-lost": 0_u64,
                    "started": false,
                    "started-at": ""
                }
            })
        });
        if field == "enable"
            && let Some(started) = row.pointer_mut("/statistics/started")
        {
            *started = json!(true);
        }
    }
    json!({"monitor": {"capture": {"interface": rows}}})
}
