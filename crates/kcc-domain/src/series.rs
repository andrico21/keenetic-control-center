//! The series and rankings of the router's monitoring reads (`show ... rrd`, `show ip hotspot
//! summary|chart`), bounded so that a long answer never stalls a surface.
//!
//! Evidence: the capture of a KN-1811 on 5.1.10 holds no answer of these reads (the router
//! refused them without arguments), so the shapes are ASSUMED from the manual and the
//! firmware's other `rrd` reads: a list of points, bare or under `data`, each point
//! `{t, v}`, `[t, v]` or a bare number, and a ranking as a list of client rows (bare or as
//! the first list of an object) whose numeric members are the measured values. A member the
//! decoder does not know is left out; a point it cannot read is counted in `skipped`.

use alloc::collections::BTreeMap;

use kcc_catalog::ValidationIssue;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{DomainError, Result};

/// The most points of a series kept; the newest ones when the router lists more.
pub const MAX_POINTS: usize = 600;

/// The most rows of a ranking kept.
pub const MAX_ROWS: usize = 100;

/// Member names that hold a point's time.
const TIME_KEYS: [&str; 3] = ["t", "time", "timestamp"];

/// Member names that hold a point's value.
const VALUE_KEYS: [&str; 2] = ["v", "value"];

/// Member names that identify a ranking row rather than measure it, by what they identify.
const MAC_KEYS: [&str; 1] = ["mac"];
/// Member names that hold a row's name.
const NAME_KEYS: [&str; 2] = ["name", "hostname"];
/// Member names that hold a row's address.
const ADDRESS_KEYS: [&str; 2] = ["ip", "address"];

/// What a series read asks for: the attribute to chart and how coarse the series is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Window<'text> {
    /// The attribute keyword (`rxspeed`, `load`, ...); the catalog matches it without regard
    /// to letter case.
    pub attribute: &'text str,
    /// The detail level the router keeps a series at; the router's default when absent.
    pub detail: Option<u8>,
}

impl<'text> Window<'text> {
    /// A window of `attribute` at `detail`.
    #[inline]
    #[must_use]
    pub const fn new(attribute: &'text str, detail: Option<u8>) -> Self {
        Self { attribute, detail }
    }

    /// The command arguments the window names, to which a read adds its target.
    pub(crate) fn arguments(self) -> Map<String, Value> {
        let mut arguments = Map::new();
        drop(arguments.insert(
            "attribute".to_owned(),
            json!(self.attribute.to_ascii_lowercase()),
        ));
        if let Some(detail) = self.detail {
            drop(arguments.insert("detail".to_owned(), json!(detail.to_string())));
        }
        arguments
    }
}

/// One sample of a series.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Point {
    /// Seconds since the epoch the router stamps the sample with, when it does.
    pub time: Option<i64>,
    /// The measured value in whole units; `None` for a gap in the series.
    pub value: Option<i64>,
}

/// A bounded time series.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Series {
    /// The newest [`MAX_POINTS`] samples at most, oldest first.
    pub points: Vec<Point>,
    /// How many samples the router listed.
    pub total: usize,
    /// How many of them were not a sample the decoder reads.
    pub skipped: usize,
}

/// One client row of a ranking.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Rank {
    /// The client's MAC address.
    pub mac: Option<String>,
    /// The client's name.
    pub name: Option<String>,
    /// The client's address.
    pub ip: Option<String>,
    /// Every numeric member of the row in whole units by its name (`rxbytes`, `txspeed`, ...).
    pub values: BTreeMap<String, i64>,
}

/// A bounded ranking of clients.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Ranking {
    /// The first [`MAX_ROWS`] rows at most, in the router's order.
    pub rows: Vec<Rank>,
    /// How many rows the router listed.
    pub total: usize,
}

/// Whether `error` says the router's model lacks the read (the catalog probed it absent), so a
/// surface can say "this router does not offer it" instead of a failure.
#[inline]
#[must_use]
pub fn is_unavailable(error: &DomainError) -> bool {
    matches!(
        error,
        DomainError::Validation { issues }
            if issues.iter().any(|issue| matches!(issue, ValidationIssue::UnknownPath { path: _ }))
    )
}

/// A whole number the router wrote as a JSON number or as decimal text. A fraction is dropped
/// (the series are counters, speeds and percentages) and an exponent form is not read.
fn whole(value: &Value) -> Option<i64> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.trim().to_owned(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => return None,
    };
    if text.contains(['e', 'E']) {
        return None;
    }
    text.split('.')
        .next()
        .and_then(|integer| integer.parse().ok())
}

/// The first member of `row` among `keys`.
fn first<'row>(row: &'row Map<String, Value>, keys: &[&str]) -> Option<&'row Value> {
    keys.iter().find_map(|key| row.get(*key))
}

/// The text member of `row` among `keys`.
fn text(row: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    first(row, keys)
        .and_then(Value::as_str)
        .filter(|found| !found.is_empty())
        .map(str::to_owned)
}

/// One sample, or `None` when `raw` is no sample the decoder reads.
fn point(raw: &Value) -> Option<Point> {
    match raw {
        Value::Object(row) => {
            let time = first(row, &TIME_KEYS).and_then(whole);
            let value = first(row, &VALUE_KEYS).map_or_else(
                || {
                    row.iter()
                        .filter(|(key, _)| !TIME_KEYS.contains(&key.as_str()))
                        .find_map(|(_, found)| whole(found))
                },
                whole,
            );
            (time.is_some() || value.is_some()).then_some(Point { time, value })
        }
        Value::Array(pair) => match pair.as_slice() {
            [time, value] => Some(Point {
                time: whole(time),
                value: whole(value),
            }),
            _ => None,
        },
        Value::Number(_) | Value::String(_) => whole(raw).map(|found| Point {
            time: None,
            value: Some(found),
        }),
        Value::Null | Value::Bool(_) => None,
    }
}

/// The list an answer holds: the answer itself, the `data` member of an object, or nothing
/// for an object without one (a series the router does not keep).
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for an answer that is neither a list nor an object.
fn listed<'answer>(answer: &'answer Value, keys: &[&str]) -> Result<&'answer [Value]> {
    match answer {
        Value::Array(rows) => Ok(rows),
        Value::Object(members) => Ok(first(members, keys)
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            Err(DomainError::InvalidResponse)
        }
    }
}

impl Series {
    /// Reads the answer of an `rrd` read.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidResponse`] for an answer that is neither a list nor an
    /// object.
    pub(crate) fn decode(answer: &Value) -> Result<Self> {
        let rows = listed(answer, &["data", "points"])?;
        let total = rows.len();
        let mut points: Vec<Point> = rows.iter().filter_map(point).collect();
        let skipped = total.saturating_sub(points.len());
        let surplus = points.len().saturating_sub(MAX_POINTS);
        drop(points.drain(..surplus));
        Ok(Self {
            points,
            total,
            skipped,
        })
    }
}

impl Ranking {
    /// Reads the answer of a `show ip hotspot summary` or `chart` read.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidResponse`] for an answer that is neither a list nor an
    /// object.
    pub(crate) fn decode(answer: &Value) -> Result<Self> {
        let listed_rows = match answer {
            Value::Object(members) => members
                .values()
                .find_map(Value::as_array)
                .map_or(&[][..], Vec::as_slice),
            Value::Array(list) => list,
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                return Err(DomainError::InvalidResponse);
            }
        };
        let total = listed_rows.len();
        let rows = listed_rows
            .iter()
            .take(MAX_ROWS)
            .filter_map(Value::as_object)
            .map(|row| Rank {
                mac: text(row, &MAC_KEYS),
                name: text(row, &NAME_KEYS),
                ip: text(row, &ADDRESS_KEYS),
                values: row
                    .iter()
                    .filter_map(|(key, found)| whole(found).map(|value| (key.clone(), value)))
                    .collect(),
            })
            .collect();
        Ok(Self { rows, total })
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests;
