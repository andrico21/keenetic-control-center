//! Interface and WireGuard projections.

use core::fmt::Write as _;

use md5::{Digest as _, Md5};
use serde_json::{Map, Value, json};

use super::matching;

mod wan;

/// Synthetic encoded marker with plausible NS3 length and no recoverable secret material.
const NS3_PRESENCE: &str = "000000000000000000000000";

/// Projects configured interfaces and WireGuard peer details.
pub(super) fn interfaces(command_lines: &[Vec<String>]) -> Value {
    let mut result = Map::new();
    for words in matching(command_lines, &["interface"]) {
        let Some((name, command)) = words.split_first() else {
            continue;
        };
        let entry = result.entry(name.clone()).or_insert_with(
            || json!({"id":name,"interface-name":name,"ipcp":{"default-route":false}}),
        );
        let Some(fields) = entry.as_object_mut() else {
            continue;
        };
        wan::extend(fields, command);
        link(fields, command);
        match command {
            [field, value]
                if matches!(field.as_str(), "description" | "ssid" | "security-level") =>
            {
                drop(fields.insert(field.clone(), Value::String(value.clone())));
            }
            [field, code] if field == "country-code" => {
                drop(fields.insert(field.clone(), json!({"code": code})));
            }
            [state] if matches!(state.as_str(), "up" | "down") => {
                drop(fields.insert("state".to_owned(), Value::String(state.clone())));
            }
            [ip, access_group, acl, direction] if ip == "ip" && access_group == "access-group" => {
                let bindings = fields.entry("ip".to_owned()).or_insert_with(|| json!({}));
                if let Some(rows) = bindings
                    .as_object_mut()
                    .map(|branch| branch.entry("access-group").or_insert_with(|| json!([])))
                    .and_then(Value::as_array_mut)
                {
                    rows.push(json!({"acl":acl,"direction":direction}));
                }
            }
            [authentication, wpa_psk, marker]
                if authentication == "authentication"
                    && wpa_psk == "wpa-psk"
                    && marker == "ns3" =>
            {
                drop(fields.insert("authentication".to_owned(), json!({"wpa-psk":{"ns3":true}})));
            }
            [authentication, password, marker]
                if authentication == "authentication"
                    && password == "password"
                    && marker == "ns3" =>
            {
                if let Some(kind) = ["PPPoE", "L2TP", "PPTP"]
                    .into_iter()
                    .find(|kind| name.starts_with(kind))
                {
                    drop(fields.insert("type".to_owned(), Value::String(kind.to_owned())));
                }
                drop(fields.insert(
                    "authentication".to_owned(),
                    json!({"password":{"ns3":NS3_PRESENCE}}),
                ));
            }
            [wireguard, private_key]
                if wireguard == "wireguard" && private_key == "private-key" =>
            {
                wireguard_identity(fields, name);
                drop(fields.insert("private-key".to_owned(), json!({"present":true})));
            }
            [wireguard, private_key, _]
                if wireguard == "wireguard" && private_key == "private-key" =>
            {
                wireguard_identity(fields, name);
                drop(fields.insert("private-key".to_owned(), json!({"present":true})));
            }
            [wireguard, listen_port, port]
                if wireguard == "wireguard" && listen_port == "listen-port" =>
            {
                wireguard_identity(fields, name);
                drop(fields.insert("listen-port".to_owned(), Value::String(port.clone())));
            }
            [wireguard, obfs_key, _] if wireguard == "wireguard" && obfs_key == "obfs-key" => {
                wireguard_identity(fields, name);
                drop(fields.insert("obfs-key".to_owned(), json!({"present":true})));
            }
            [wireguard, peer, key, tail @ ..] if wireguard == "wireguard" && peer == "peer" => {
                wireguard_identity(fields, name);
                peer_field(fields, key, tail);
                peer_row(fields, key, tail);
            }
            _ => {}
        }
    }
    Value::Object(result)
}

/// Projects the link settings of an Ethernet port: its forced speed and duplex, flow control
/// and link aggregation.
fn link(fields: &mut Map<String, Value>, command: &[String]) {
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

/// Projects configured interfaces as `show interface` reports them: without the radio's
/// `country-code` and the `wireguard.peer` rows, which a 5.1.10 router keeps only in its
/// configuration.
pub(super) fn shown(command_lines: &[Vec<String>]) -> Value {
    let mut projected = interfaces(command_lines);
    for entry in projected
        .as_object_mut()
        .into_iter()
        .flat_map(Map::values_mut)
    {
        if let Some(fields) = entry.as_object_mut() {
            drop(fields.remove("country-code"));
            drop(fields.remove("wireguard"));
            drop(fields.remove("flowcontrol"));
            let aggregated = fields
                .remove("switchport")
                .is_some_and(|branch| branch.get("link-group") == Some(&Value::Bool(true)));
            if aggregated {
                drop(fields.insert("link-group".to_owned(), json!({"enabled": true})));
            }
        }
    }
    projected
}

/// Adds deterministic public identity without exposing private-key material.
fn wireguard_identity(fields: &mut Map<String, Value>, name: &str) {
    drop(fields.insert("type".to_owned(), Value::String("Wireguard".to_owned())));
    let digest = Md5::digest(name.as_bytes());
    let mut public_key = String::from("fake-");
    for byte in digest {
        let _result = write!(public_key, "{byte:02x}");
    }
    drop(fields.insert("public-key".to_owned(), Value::String(public_key)));
}

/// Adds one non-secret peer property or a secret-presence marker.
fn peer_field(fields: &mut Map<String, Value>, key: &str, tail: &[String]) {
    let peers_entry = fields
        .entry("peers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(peers) = peers_entry.as_object_mut() else {
        return;
    };
    let selected = peers
        .entry(key.to_owned())
        .or_insert_with(|| json!({"public-key":key}));
    let Some(peer) = selected.as_object_mut() else {
        return;
    };
    match tail {
        [field, values @ ..] if field == "allow-ips" => {
            let held = peer
                .entry(field.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(list) = held.as_array_mut() {
                list.extend(values.iter().cloned().map(Value::String));
            }
        }
        [field, values @ ..] if matches!(field.as_str(), "endpoint" | "keepalive-interval") => {
            drop(peer.insert(
                field.clone(),
                Value::Array(values.iter().cloned().map(Value::String).collect()),
            ));
        }
        [field, ..] if matches!(field.as_str(), "preshared-key" | "obfs-key") => {
            drop(peer.insert(field.clone(), json!({"present":true})));
        }
        _ => {}
    }
}

/// Adds one peer line to the interface's `wireguard.peer` rows, as a 5.1.10 router keeps them.
///
/// The rows are an array of objects carrying the peer's whole `key`, its `comment`, its
/// `endpoint` as the one `host:port` member `address`, its `keepalive-interval` and its
/// `allow-ips` rows of `address` and `mask`.
fn peer_row(fields: &mut Map<String, Value>, key: &str, tail: &[String]) {
    let Some(rows) = fields
        .entry("wireguard".to_owned())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .map(|node| node.entry("peer").or_insert_with(|| json!([])))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let position = rows
        .iter()
        .position(|row| row.get("key").and_then(Value::as_str) == Some(key));
    let index = position.unwrap_or_else(|| {
        rows.push(json!({"key": key}));
        rows.len().saturating_sub(1)
    });
    let Some(row) = rows.get_mut(index).and_then(Value::as_object_mut) else {
        return;
    };
    match tail {
        [field, address, mask] if field == "allow-ips" => {
            if let Some(list) = row
                .entry("allow-ips")
                .or_insert_with(|| json!([]))
                .as_array_mut()
            {
                list.push(json!({"address": address, "mask": mask}));
            }
        }
        [field, text] if field == "comment" => {
            drop(row.insert("comment".to_owned(), Value::String(text.clone())));
        }
        [field, address, port] if field == "endpoint" => {
            drop(row.insert(
                "endpoint".to_owned(),
                json!({"address": format!("{address}:{port}")}),
            ));
        }
        [field, address] if field == "endpoint" => {
            drop(row.insert("endpoint".to_owned(), json!({"address": address})));
        }
        [field, seconds] if field == "keepalive-interval" => {
            let interval = seconds
                .parse::<u64>()
                .map_or_else(|_error| Value::String(seconds.clone()), Value::from);
            drop(row.insert(
                "keepalive-interval".to_owned(),
                json!({"interval": interval}),
            ));
        }
        [field, ..] if field == "preshared-key" => {
            drop(row.insert("preshared-key".to_owned(), json!("<redacted>")));
        }
        _ => {}
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and is not rendered API documentation"
)]
mod tests {
    use kcc_config::config_text::{Ast, ParseError, parse};
    use serde_json::{Value, json};

    use crate::{cli_engine::engine::apply, projection::configuration};

    /// The projected state of `Bridge0` after applying `states` in order.
    fn state_after(states: &[&str]) -> Result<Value, ParseError> {
        let mut ast: Ast = parse("interface Bridge0\n")?;
        for state in states {
            assert!(
                apply(&mut ast, &format!("interface Bridge0 {state}")),
                "{state}"
            );
        }
        Ok(configuration(&ast)
            .pointer("/interface/Bridge0/state")
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// The last `up` or `down` written to an interface is its state, as on a router.
    #[test]
    fn the_last_up_or_down_wins() -> Result<(), ParseError> {
        for (states, expected) in [
            (&["up", "down"][..], "down"),
            (&["down", "up"][..], "up"),
            (&["up", "down", "up"][..], "up"),
            (&["down", "up", "down"][..], "down"),
            (&["up", "up"][..], "up"),
            (&["down", "down"][..], "down"),
        ] {
            assert_eq!(state_after(states)?, json!(expected), "{states:?}");
        }
        Ok(())
    }
}
