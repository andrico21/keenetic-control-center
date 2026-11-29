//! Schedule projections in the shapes of a 5.1.10 router: objects keyed by schedule name.

use serde_json::{Map, Value, json};

use super::matching;

/// Projects `show rc schedule`: each schedule's description and its `action` rows with the
/// configuration words as text.
pub(super) fn configured(lines: &[Vec<String>]) -> Value {
    let mut schedules = Map::new();
    for words in matching(lines, &["schedule"]) {
        let Some((name, tail)) = words.split_first() else {
            continue;
        };
        let entry = schedules
            .entry(name.clone())
            .or_insert_with(|| json!({"action": []}));
        match tail {
            [field, text] if field == "description" => {
                if let Some(fields) = entry.as_object_mut() {
                    drop(fields.insert("description".to_owned(), json!(text)));
                }
            }
            [field, action, minute, hour, dow] if field == "action" => {
                if let Some(actions) = entry.get_mut("action").and_then(Value::as_array_mut) {
                    actions.push(json!({"action":action,"min":minute,"hour":hour,"dow":dow}));
                }
            }
            _ => {}
        }
    }
    Value::Object(schedules)
}

/// Projects `show schedule`: the fixture's schedules with one row per configured action
/// of each configured schedule; a fixture that is not an object is answered as given.
pub(super) fn shown(fixture: Option<&Value>, lines: &[Vec<String>]) -> Value {
    let mut schedules = match fixture {
        Some(Value::Object(entries)) => entries.clone(),
        Some(other) => return other.clone(),
        None => Map::new(),
    };
    if let Value::Object(entries) = configured(lines) {
        for (name, entry) in entries {
            let rows = entry
                .get("action")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(runtime)
                .collect();
            drop(schedules.insert(name, json!({"action": Value::Array(rows)})));
        }
    }
    Value::Object(schedules)
}

/// The `show schedule` row of one configured action row.
fn runtime(action: &Value) -> Value {
    let text = |key: &str| action.get(key).and_then(Value::as_str).unwrap_or_default();
    json!({
        "type": text("action"),
        "time": format!("{:0>2}:{:0>2}", text("hour"), text("min")),
        "dow": text("dow"),
        "left": 0_u32,
    })
}
