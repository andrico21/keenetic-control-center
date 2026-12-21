//! The `filter` node of `show rc ip hotspot`, the keyword filter.
//!
//! Assumed from the catalog (the capture router has no keyword filter component, so its `show rc
//! ip hotspot` holds no `filter`): `profile` as a map keyed by name of `{description,
//! object-group, schedule, enable}`, `assign.host[]` rows `{host, profile}` and
//! `assign.interface[]` rows `{interface, profile}`. The node is absent while no line
//! configures anything under `ip hotspot filter`.

use serde_json::{Map, Value, json};

use super::matching;

/// The `filter` node, or `None` while nothing is configured under it.
pub(super) fn node(lines: &[Vec<String>]) -> Option<Value> {
    let mut profiles = Map::new();
    let mut hosts = Vec::new();
    let mut interfaces = Vec::new();
    for words in matching(lines, &["ip", "hotspot", "filter"]) {
        match words {
            [profile, name, tail @ ..] if profile == "profile" => {
                let entry = profiles.entry(name).or_insert_with(|| json!({}));
                if let Some(members) = entry.as_object_mut() {
                    member(members, tail);
                }
            }
            [assign, kind, who, name] if assign == "assign" => match kind.as_str() {
                "host" => hosts.push(json!({"host": who, "profile": name})),
                "interface" => interfaces.push(json!({"interface": who, "profile": name})),
                _ => {}
            },
            _ => {}
        }
    }
    let mut filter = Map::new();
    if !profiles.is_empty() {
        drop(filter.insert("profile".to_owned(), Value::Object(profiles)));
    }
    let mut assign = Map::new();
    if !hosts.is_empty() {
        drop(assign.insert("host".to_owned(), Value::Array(hosts)));
    }
    if !interfaces.is_empty() {
        drop(assign.insert("interface".to_owned(), Value::Array(interfaces)));
    }
    if !assign.is_empty() {
        drop(filter.insert("assign".to_owned(), Value::Object(assign)));
    }
    (!filter.is_empty()).then_some(Value::Object(filter))
}

/// One member line of a profile: its description, group, schedule or switch.
fn member(members: &mut Map<String, Value>, tail: &[String]) {
    match tail {
        [key, value] if matches!(key.as_str(), "description" | "object-group" | "schedule") => {
            drop(members.insert(key.clone(), json!(value)));
        }
        [key] if key == "enable" => {
            drop(members.insert(key.clone(), Value::Bool(true)));
        }
        _ => {}
    }
}
