//! Station fields projected from interface CLI leaves, as `show rc interface` keeps them.
//!
//! The capture of a KN-1811 on 5.1.10 holds two unconfigured stations whose members are
//! `encryption`, `ip`, `security-level` and `standby`. A configured station is assumed to
//! carry `ssid`, `authentication` and `up` as an access point does, and its security as one
//! `true` member of `encryption` per word.

use serde_json::{Map, Value, json};

use super::super::insert_path;

/// Whether `name` is a station: its last path word starts with `WifiStation`.
fn is_station(name: &str) -> bool {
    name.rsplit('/')
        .next()
        .is_some_and(|word| word.starts_with("WifiStation"))
}

/// Adds the type of the station `name` and the fields of one of its lines.
pub(super) fn extend(fields: &mut Map<String, Value>, name: &str, command: &[String]) {
    if !is_station(name) {
        return;
    }
    drop(fields.insert("type".to_owned(), json!("WifiStation")));
    match command {
        [state] if state == "up" => {
            drop(fields.insert("up".to_owned(), json!(true)));
        }
        [encryption, word] if encryption == "encryption" => {
            insert_path(fields, &["encryption", word.as_str()], json!(true));
        }
        _ => {}
    }
}
