//! Keys of the interface rows a configuration adds to a listed fixture.

use serde_json::{Map, Value, json};

/// `configured` with each port row moved under the key the `listed` rows give that port.
///
/// A real router keys its ports by number and names them in `id`: a row that names such a
/// port moves under that key, so one port is one row and its configured settings land on the
/// row the router lists.
pub(in crate::projection) fn keyed_like(listed: &Value, configured: Value) -> Value {
    let Value::Object(rows) = configured else {
        return configured;
    };
    let keys: Map<String, Value> = listed
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, row)| Some((row.get("id")?.as_str()?.to_owned(), json!(key))))
        .collect();
    let mut keyed = Map::new();
    for (name, mut row) in rows {
        let key = keys.get(&name).and_then(Value::as_str).map(str::to_owned);
        if let (Some(_), Some(fields)) = (&key, row.as_object_mut()) {
            drop(fields.remove("id"));
            drop(fields.remove("interface-name"));
        }
        drop(keyed.insert(key.unwrap_or(name), row));
    }
    Value::Object(keyed)
}
