//! What the router reports about packet capture, cable diagnostics and its self-test.
//!
//! A capture rule is the set of `monitor capture interface <name> ...` lines the running
//! configuration holds for one interface; the capture itself is reported by `show monitor
//! capture interface status` (run-10 capture of a KN-1811 on 5.1.10: one object per
//! interface under `monitor.capture.interface`, each with an `id`, the `capture-file` and a
//! `statistics` object of counters, the `started` flag and the `started-at` stamp). The cable
//! and self-test answers are not captured (the owner's router refused them), so they are kept
//! as the flat key and value rows the router answered, never as an invented shape.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::lenient;

/// The most rows of a cable-diagnostics or self-test answer the domain keeps.
pub const MAX_REPORT_ROWS: usize = 128;

/// The longest value of a report row, in characters.
const MAX_VALUE_CHARS: usize = 256;

/// The deepest member of an answer a report row reaches.
const MAX_DEPTH: usize = 4;

/// The capture lines the running configuration holds for one interface.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct CaptureRule {
    /// The interface, spelled as the configuration spells it.
    pub interface: String,
    /// The capture buffer, in kilobytes.
    pub buffer_size_kb: Option<u64>,
    /// The most data one capture writes, in kilobytes.
    pub capture_size_kb: Option<u64>,
    /// How long one capture runs, in milliseconds.
    pub timeout_ms: Option<u64>,
    /// The largest frame kept, in bytes.
    pub max_frame_size: Option<u64>,
    /// The direction of the captured frames, as the router spells it.
    pub direction: Option<String>,
    /// The packet filter program.
    pub filter: Option<String>,
    /// The storage directory the capture file is written to.
    pub output_directory: Option<String>,
    /// Whether the interface listens in promiscuous mode.
    pub promiscuous: bool,
    /// Whether the interface listens in monitor mode.
    pub monitor_mode: bool,
    /// Whether the capture is switched on.
    pub enabled: bool,
}

impl CaptureRule {
    /// Whether the rule bounds a capture: by its duration or by the data it writes.
    #[inline]
    #[must_use]
    pub const fn is_bounded(&self) -> bool {
        self.timeout_ms.is_some() || self.capture_size_kb.is_some()
    }
}

/// The counters of one capture.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Statistics {
    /// Bytes written to the capture file.
    #[serde(deserialize_with = "lenient::opt_number")]
    bytes_captured: Option<u64>,
    /// Bytes the capture may write in all.
    #[serde(deserialize_with = "lenient::opt_number")]
    bytes_total: Option<u64>,
    /// How long the capture has run.
    #[serde(deserialize_with = "lenient::opt_text")]
    capture_duration: Option<String>,
    /// The capture file the counters belong to.
    #[serde(deserialize_with = "lenient::opt_text")]
    file: Option<String>,
    /// Frames written.
    #[serde(deserialize_with = "lenient::opt_number")]
    frames_captured: Option<u64>,
    /// Frames the router dropped.
    #[serde(deserialize_with = "lenient::opt_number")]
    frames_dropped: Option<u64>,
    /// Frames lost before the router saw them.
    #[serde(deserialize_with = "lenient::opt_number")]
    frames_lost: Option<u64>,
    /// Whether a capture is running.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    started: Option<bool>,
    /// When the running capture started.
    #[serde(deserialize_with = "lenient::opt_text")]
    started_at: Option<String>,
}

/// One interface of the `status` answer.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct StatusRow {
    /// The interface's name, when the row carries it.
    #[serde(deserialize_with = "lenient::opt_text")]
    id: Option<String>,
    /// The capture file.
    #[serde(deserialize_with = "lenient::opt_text")]
    capture_file: Option<String>,
    /// The counters.
    statistics: Statistics,
}

/// How a capture on one interface stands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct CaptureStatus {
    /// The interface.
    pub interface: String,
    /// The capture file.
    pub capture_file: Option<String>,
    /// Whether a capture is running.
    pub started: bool,
    /// When the running capture started.
    pub started_at: Option<String>,
    /// How long the capture has run.
    pub duration: Option<String>,
    /// Bytes written to the capture file.
    pub bytes_captured: Option<u64>,
    /// Bytes the capture may write in all.
    pub bytes_total: Option<u64>,
    /// Frames written.
    pub frames_captured: Option<u64>,
    /// Frames the router dropped.
    pub frames_dropped: Option<u64>,
    /// Frames lost before the router saw them.
    pub frames_lost: Option<u64>,
}

impl StatusRow {
    /// The row as the status of the interface `key`.
    pub(super) fn into_status(self, key: &str) -> CaptureStatus {
        let counters = self.statistics;
        CaptureStatus {
            interface: self.id.unwrap_or_else(|| key.to_owned()),
            capture_file: self.capture_file.or(counters.file),
            started: counters.started.unwrap_or(false),
            started_at: counters.started_at,
            duration: counters.capture_duration,
            bytes_captured: counters.bytes_captured,
            bytes_total: counters.bytes_total,
            frames_captured: counters.frames_captured,
            frames_dropped: counters.frames_dropped,
            frames_lost: counters.frames_lost,
        }
    }
}

/// One member of a cable-diagnostics or self-test answer, by its path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ReportRow {
    /// The member's path in the answer, its keys joined by dots.
    pub key: String,
    /// The member's value as text, cut at 256 characters.
    pub value: String,
}

/// The rows of `answer`: every scalar member by its path, at most [`MAX_REPORT_ROWS`] of them
/// and four levels deep, in the answer's own order.
pub(super) fn report_rows(answer: &Value) -> Vec<ReportRow> {
    let mut rows = Vec::new();
    collect(answer, &mut String::new(), 0, &mut rows);
    rows
}

/// Adds the scalar members of `value` below `path` to `rows`.
fn collect(value: &Value, path: &mut String, depth: usize, rows: &mut Vec<ReportRow>) {
    if rows.len() >= MAX_REPORT_ROWS {
        return;
    }
    let children: Vec<(String, &Value)> = match value {
        Value::Object(members) if depth < MAX_DEPTH => members
            .iter()
            .map(|(name, member)| (name.clone(), member))
            .collect(),
        Value::Array(items) if depth < MAX_DEPTH => items
            .iter()
            .enumerate()
            .map(|(index, member)| (index.to_string(), member))
            .collect(),
        Value::Object(_) | Value::Array(_) | Value::Null => return,
        Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            rows.push(ReportRow {
                key: path.clone(),
                value: shown(value),
            });
            return;
        }
    };
    for (name, member) in children {
        let restore = path.len();
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(&name);
        collect(member, path, depth.saturating_add(1), rows);
        path.truncate(restore);
    }
}

/// A scalar as text, cut at the value bound.
fn shown(value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            value.to_string()
        }
    };
    text.chars().take(MAX_VALUE_CHARS).collect()
}
