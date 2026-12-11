//! A configuration list a router prints in one of several shapes.

use serde_json::Value;

use super::{keyed_rows, rows};

/// The rows of a configuration list a router prints as a list, one row, `{}` or a map keyed by
/// `key`.
///
/// An object whose members are all objects is a map of rows (each gets its key as `key`), any
/// other object is one row.
#[inline]
#[must_use]
pub fn or_rows(value: &Value, key: &str) -> Value {
    match value {
        Value::Object(members) if !members.is_empty() && members.values().all(Value::is_object) => {
            keyed_rows(value, key)
        }
        Value::Object(_)
        | Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Array(_) => rows(value),
    }
}
