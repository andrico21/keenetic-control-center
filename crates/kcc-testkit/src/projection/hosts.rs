//! Named account and registered-host projections.

use alloc::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::matching;

/// Projects users keyed by login name, each with its `tag` list and its password hashes
/// only, as `password: {md5: {hash}, nt: {hash}}`.
pub(super) fn users(command_lines: &[Vec<String>]) -> Value {
    let mut projected = BTreeMap::<String, Map<String, Value>>::new();
    for words in matching(command_lines, &["user"]) {
        let Some((name, fields)) = words.split_first() else {
            continue;
        };
        let user = projected
            .entry(name.clone())
            .or_insert_with(|| Map::from_iter([("tag".to_owned(), json!([]))]));
        match fields {
            [tag, value] if tag == "tag" => push_string(user, "tag", value),
            [password, format, digest]
                if password == "password" && matches!(format.as_str(), "md5" | "nt") =>
            {
                if let Some(hashes) = user
                    .entry("password")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                {
                    drop(hashes.insert(format.clone(), json!({"hash": digest})));
                }
            }
            _ => {}
        }
    }
    Value::Object(
        projected
            .into_iter()
            .map(|(name, user)| (name, Value::Object(user)))
            .collect(),
    )
}

/// Projects `show ip hotspot` in the router's `{"host":[...]}` envelope.
///
/// Each registration of the running configuration is merged into the fixture's host of
/// that MAC, or added as an offline host (no `interface`); a fixture given as a bare list
/// keeps that shape.
pub(super) fn hotspot(command_lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let (mut rows, bare) = fixture_rows(fixture, "host");
    let registered = matching(command_lines, &["known", "host"])
        .filter_map(|words| match words {
            [name, mac] => Some((mac.clone(), name.clone())),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    for (mac, name) in registered {
        let index = rows
            .iter()
            .position(|candidate| candidate.get("mac").and_then(Value::as_str) == Some(&mac))
            .unwrap_or_else(|| {
                rows.push(offline_host(&mac));
                rows.len().saturating_sub(1)
            });
        let Some(fields) = rows.get_mut(index).and_then(Value::as_object_mut) else {
            continue;
        };
        drop(fields.insert("name".to_owned(), Value::String(name)));
        drop(fields.insert("registered".to_owned(), Value::Bool(true)));
        for command in matching(command_lines, &["ip", "hotspot", "host", &mac]) {
            match command {
                [access] if matches!(access.as_str(), "permit" | "deny") => {
                    drop(fields.insert("access".to_owned(), Value::String(access.clone())));
                }
                [field, value] if matches!(field.as_str(), "policy" | "schedule") => {
                    drop(fields.insert(field.clone(), Value::String(value.clone())));
                }
                _ => {}
            }
        }
    }
    enveloped("host", rows, bare)
}

/// Projects `show ip dhcp bindings` in the router's `{"lease":[...]}` envelope.
///
/// The fixture's leases come first, then one never-expiring lease per static
/// `ip dhcp host`; a fixture given as a bare list keeps that shape.
pub(super) fn leases(command_lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let (mut rows, bare) = fixture_rows(fixture, "lease");
    rows.extend(
        matching(command_lines, &["ip", "dhcp", "host"]).filter_map(|words| match words {
            [mac, address] => Some(json!({
                "ip":address,"mac":mac,"via":mac,"hostname":"","expires":"infinity"
            })),
            _ => None,
        }),
    );
    enveloped("lease", rows, bare)
}

/// A registered host the router does not see: no interface, no address, no traffic.
fn offline_host(mac: &str) -> Value {
    json!({
        "mac":mac,"via":mac,"ip":"0.0.0.0","ip6":[],"hostname":"","access":"permit",
        "schedule":"","policy":"","priority":6_u8,"active":false,"rxbytes":0_u64,
        "txbytes":0_u64,"uptime":0_u64,"mws-backhaul":false
    })
}

/// The rows of `fixture`, a list under `field` or a bare list, and whether it was bare.
fn fixture_rows(fixture: Option<&Value>, field: &str) -> (Vec<Value>, bool) {
    match fixture {
        Some(Value::Array(rows)) => (rows.clone(), true),
        Some(other) => (
            other
                .get(field)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            false,
        ),
        None => (Vec::new(), false),
    }
}

/// `rows` as a bare list, or in the router's object envelope under `field`.
fn enveloped(field: &str, rows: Vec<Value>, bare: bool) -> Value {
    if bare {
        Value::Array(rows)
    } else {
        json!({field: rows})
    }
}

/// Adds a string to an array field.
fn push_string(fields: &mut Map<String, Value>, key: &str, value: &str) {
    let entry = fields
        .entry(key.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(items) = entry {
        items.push(Value::String(value.to_owned()));
    }
}
