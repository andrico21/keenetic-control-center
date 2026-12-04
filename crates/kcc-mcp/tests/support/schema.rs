//! Schema reading for the log masking suite: which members of a tool take a typed line, and the
//! text around a value in a log.

use alloc::collections::BTreeSet;

use rmcp::model::Tool;
use serde_json::{Map, Value, json};

/// The members, by the names the tool schemas give them, in which a client types a command
/// line, a search, a path or a request body.
pub(crate) const TYPED: [&str; 7] = [
    "prefix",
    "query",
    "line",
    "path",
    "catalog_path",
    "value",
    "items",
];

/// The names of the properties of `schema` and of every schema inside it.
pub(crate) fn property_names(schema: &Value, names: &mut BTreeSet<String>) {
    match schema {
        Value::Object(object) => {
            if let Some(Value::Object(properties)) = object.get("properties") {
                names.extend(properties.keys().cloned());
            }
            object
                .values()
                .for_each(|inner| property_names(inner, names));
        }
        Value::Array(items) => items.iter().for_each(|inner| property_names(inner, names)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The top-level properties of the input schema of `tool`.
pub(crate) fn properties(tool: &Tool) -> Map<String, Value> {
    Value::Object((*tool.input_schema).clone())
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// `marker` as a value of the member `property` describes: an item of a list when it is a
/// list, so that the call is not refused for its type before anything is logged about it.
pub(crate) fn typed_value(property: &Value, marker: &str) -> Value {
    if property.to_string().contains("\"array\"") {
        json!([marker])
    } else {
        json!(marker)
    }
}

/// What surrounds `value` in `log`: the text before and after it.
pub(crate) fn around(log: &str, value: &str) -> String {
    let Some(found) = log.find(value) else {
        return String::new();
    };
    let start = found.saturating_sub(160);
    let end = found.saturating_add(value.len()).saturating_add(60);
    log.get(start..end.min(log.len()))
        .unwrap_or_default()
        .to_owned()
}
