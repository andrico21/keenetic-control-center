//! The wireless access list of an interface, projected from its CLI leaves.
//!
//! Captured: `mac.access-list.type` is a word (`none`, `permit`, `deny`) and
//! `mac.access-list.address` a list of MAC texts, present only while the interface has an
//! entry. The type stays while the addresses change, and an address is listed in the
//! spelling it was configured with.

use serde_json::{Map, Value, json};

/// The `mac.access-list` object of an interface, created when it is missing.
fn node(fields: &mut Map<String, Value>) -> Option<&mut Map<String, Value>> {
    fields
        .entry("mac".to_owned())
        .or_insert_with(|| json!({}))
        .as_object_mut()?
        .entry("access-list")
        .or_insert_with(|| json!({}))
        .as_object_mut()
}

/// Adds the access-list leaves of one interface line to `fields`.
pub(super) fn extend(fields: &mut Map<String, Value>, command: &[String]) {
    let [mac, list, field, value] = command else {
        return;
    };
    if mac != "mac" || list != "access-list" {
        return;
    }
    let Some(entry) = node(fields) else {
        return;
    };
    match field.as_str() {
        "type" => drop(entry.insert("type".to_owned(), json!(value))),
        "address" => {
            if let Some(addresses) = entry
                .entry("address")
                .or_insert_with(|| json!([]))
                .as_array_mut()
            {
                addresses.push(json!(value));
            }
        }
        _ => {}
    }
}
