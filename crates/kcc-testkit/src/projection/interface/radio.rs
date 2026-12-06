//! Radio options projected from interface CLI leaves, as `show rc interface` keeps them.
//!
//! A switch is a member `true`, beamforming a node of its kind, and the standard a list of
//! rows naming the annex.

use serde_json::{Map, Value, json};

use super::super::insert_path;

/// The radio options that are one `true` member of the interface.
const SWITCHES: [&str; 7] = [
    "tx-burst",
    "downlink-mumimo",
    "uplink-mumimo",
    "downlink-ofdma",
    "uplink-ofdma",
    "target-waketime",
    "spatial-reuse",
];

/// Adds the radio option `command` sets to the interface `fields`.
pub(super) fn extend(fields: &mut Map<String, Value>, command: &[String]) {
    match command {
        [option] if option == "vht" || SWITCHES.contains(&option.as_str()) => {
            insert_path(fields, &[option.as_str()], json!(true));
        }
        [beamforming, kind, ..] if beamforming == "beamforming" => {
            insert_path(fields, &["beamforming", kind.as_str()], json!(true));
        }
        [compatibility, annex] if compatibility == "compatibility" => {
            insert_path(fields, &["compatibility"], json!([{"annex": annex}]));
        }
        _ => {}
    }
}
