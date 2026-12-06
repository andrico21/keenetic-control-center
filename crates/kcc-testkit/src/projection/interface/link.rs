//! The link settings of an Ethernet port: its forced speed and duplex, flow control and link
//! aggregation.

use serde_json::{Map, Value, json};

/// Projects the link command `command` of a port into its configured fields.
pub(super) fn extend(fields: &mut Map<String, Value>, command: &[String]) {
    match command {
        [field, value] if matches!(field.as_str(), "speed" | "duplex") => {
            drop(fields.insert(field.clone(), Value::String(value.clone())));
        }
        [field, _on] if field == "flowcontrol" => {
            drop(fields.insert(field.clone(), Value::Bool(true)));
        }
        [switchport, link_group] if switchport == "switchport" && link_group == "link-group" => {
            let branch = fields
                .entry("switchport".to_owned())
                .or_insert_with(|| json!({}));
            if let Some(members) = branch.as_object_mut() {
                drop(members.insert("link-group".to_owned(), Value::Bool(true)));
            }
        }
        _ => {}
    }
}

/// Reports the configured link fields of a port as `show interface` does: flow control stays
/// out and a port in the aggregation group says so under `link-group`.
pub(super) fn shown(fields: &mut Map<String, Value>) {
    drop(fields.remove("flowcontrol"));
    let aggregated = fields
        .remove("switchport")
        .is_some_and(|branch| branch.get("link-group") == Some(&Value::Bool(true)));
    if aggregated {
        drop(fields.insert("link-group".to_owned(), json!({"enabled": true})));
    }
}
