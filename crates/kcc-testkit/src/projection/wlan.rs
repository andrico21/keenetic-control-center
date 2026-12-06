//! Wi-Fi networks as `show rc mws` keeps them: the `wlan` object, one member per group.
//!
//! The router answers the 802.11r key as the text it stores; the password is a stored
//! credential, projected as a marker.

use serde_json::{Map, Value, json};

use super::{insert_path, matching};

/// The `mws.wlan` members of the configuration lines, keyed by network id; empty when the
/// configuration has no network.
pub(super) fn project(command_lines: &[Vec<String>]) -> Map<String, Value> {
    let mut networks = Map::new();
    for words in matching(command_lines, &["mws", "wlan"]) {
        let Some((id, line)) = words.split_first() else {
            continue;
        };
        let entry = networks.entry(id.clone()).or_insert_with(|| json!({}));
        if let Some(fields) = entry.as_object_mut() {
            extend(fields, line);
        }
    }
    networks
}

/// Adds the member one line of a network sets.
fn extend(fields: &mut Map<String, Value>, line: &[String]) {
    match line {
        [enable] if enable == "enable" => insert_path(fields, &["enable"], json!(true)),
        [isolation] if isolation == "peer-isolation" => {
            insert_path(fields, &["peer-isolation"], json!(true));
        }
        [ssid, name, value] if ssid == "ssid" && name == "name" => {
            insert_path(fields, &["ssid", "name"], json!(value));
        }
        [wpa, psk, _] | [wpa, psk, _, _] if wpa == "wpa" && psk == "psk" => {
            insert_path(fields, &["wpa", "psk"], json!("<redacted>"));
        }
        [encryption, value] if encryption == "encryption" => {
            insert_path(fields, &["encryption"], json!(value));
        }
        [bind, interface] if bind == "bind" => {
            insert_path(fields, &["bind", "interface"], json!(interface));
        }
        [band, bands @ ..] if band == "band" && !bands.is_empty() => {
            insert_path(fields, &["band"], json!(bands));
        }
        [option, enable] if enable == "enable" && is_switch(option) => {
            insert_path(fields, &[option.as_str(), "enable"], json!(true));
        }
        [ft, mdid, value] if ft == "ft" && mdid == "mdid" => {
            insert_path(fields, &["ft", "mdid"], json!(value));
        }
        [ft, iapp, key, value] if ft == "ft" && iapp == "iapp" && key == "key" => {
            insert_path(fields, &["ft", "iapp", "key"], json!(value));
        }
        _ => {}
    }
}

/// Whether `option` has an `enable` member of its own.
fn is_switch(option: &str) -> bool {
    matches!(option, "band-steering" | "ft" | "mlo" | "rrm" | "wps")
}
