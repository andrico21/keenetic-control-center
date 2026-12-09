//! The `ntce` node of `show rc`, in the shapes of a 5.1.10 router.
//!
//! Captured on a KN-1811 5.1.10: `qos.enable` (`true`), `qos.category[]` rows `{category,
//! priority}` with the priority a number, `stats.disable` and `memory-watcher` booleans.
//! Assumed from the catalog (not captured, the router keeps no profile, assignment or
//! upstream limit): `debug`, `filter.profile` as a map keyed by name of `{type, description,
//! schedule, enable, application[], group[]}`, `filter.assign.host[]` rows `{host, profile}`,
//! `filter.assign.interface[]` rows `{interface, profile}` and `upstream.rate-limit` as a map
//! keyed by interface of `{input, output}` with a number or `auto`. The node is absent
//! (the router's "not found") while no line configures anything under `ntce`.

use serde_json::{Map, Value, json};

use super::matching;

/// The `ntce` node, or `None` while nothing is configured under it.
pub(super) fn node(lines: &[Vec<String>]) -> Option<Value> {
    let mut root = Map::new();
    let mut categories = Vec::new();
    let mut profiles = Map::new();
    let mut hosts = Vec::new();
    let mut interfaces = Vec::new();
    let mut limits = Map::new();
    for words in matching(lines, &["ntce"]) {
        match words {
            [qos, enable] if qos == "qos" && enable == "enable" => {
                drop(root.insert("qos".to_owned(), json!({"enable": true})));
            }
            [qos, category, name, priority, rank]
                if qos == "qos" && category == "category" && priority == "priority" =>
            {
                let number = rank
                    .parse::<u64>()
                    .map_or_else(|_| json!(rank), Value::from);
                categories.push(json!({"category": name, "priority": number}));
            }
            [stats, disable] if stats == "stats" && disable == "disable" => {
                drop(root.insert("stats".to_owned(), json!({"disable": true})));
            }
            [flag] if flag == "memory-watcher" || flag == "debug" => {
                drop(root.insert(flag.clone(), Value::Bool(true)));
            }
            [upstream, limit, interface, direction, rate]
                if upstream == "upstream" && limit == "rate-limit" =>
            {
                let value = rate
                    .parse::<u64>()
                    .map_or_else(|_| json!(rate), Value::from);
                let entry = limits.entry(interface.clone()).or_insert_with(|| json!({}));
                if let Some(members) = entry.as_object_mut() {
                    drop(members.insert(direction.clone(), value));
                }
            }
            [filter, assign, kind, who, name] if filter == "filter" && assign == "assign" => {
                match kind.as_str() {
                    "host" => hosts.push(json!({"host": who, "profile": name})),
                    "interface" => interfaces.push(json!({"interface": who, "profile": name})),
                    _ => {}
                }
            }
            [filter, profile, name, tail @ ..] if filter == "filter" && profile == "profile" => {
                profile_line(&mut profiles, name, tail);
            }
            _ => {}
        }
    }
    categories_into(&mut root, categories);
    members(&mut root, profiles, (hosts, interfaces), limits);
    (!root.is_empty()).then_some(Value::Object(root))
}

/// The members of the `qos` node that `categories` add.
fn categories_into(root: &mut Map<String, Value>, categories: Vec<Value>) {
    if categories.is_empty() {
        return;
    }
    let qos = root.entry("qos").or_insert_with(|| json!({}));
    if let Some(members) = qos.as_object_mut() {
        drop(members.insert("category".to_owned(), Value::Array(categories)));
    }
}

/// The `filter` and `upstream` nodes.
fn members(
    root: &mut Map<String, Value>,
    profiles: Map<String, Value>,
    (hosts, interfaces): (Vec<Value>, Vec<Value>),
    limits: Map<String, Value>,
) {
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
    if !filter.is_empty() {
        drop(root.insert("filter".to_owned(), Value::Object(filter)));
    }
    if !limits.is_empty() {
        drop(root.insert(
            "upstream".to_owned(),
            json!({"rate-limit": Value::Object(limits)}),
        ));
    }
}

/// One line of the profile `name`: the profile itself, a member or a rule.
fn profile_line(profiles: &mut Map<String, Value>, name: &str, tail: &[String]) {
    let entry = profiles.entry(name).or_insert_with(|| json!({}));
    let Some(members) = entry.as_object_mut() else {
        return;
    };
    match tail {
        [member, value] if matches!(member.as_str(), "type" | "description" | "schedule") => {
            drop(members.insert(member.clone(), json!(value)));
        }
        [member] if member == "enable" => {
            drop(members.insert(member.clone(), Value::Bool(true)));
        }
        [member, value] if matches!(member.as_str(), "application" | "group") => {
            let rules = members.entry(member.clone()).or_insert_with(|| json!([]));
            if let Some(list) = rules.as_array_mut() {
                list.push(json!(value));
            }
        }
        _ => {}
    }
}
