//! Assumed tunnel fields projected from interface CLI leaves.
//!
//! No capture of a router with a tunnel connection exists: the type follows the name, and the
//! server, the ends and the `EoIP` number are the plain members the catalog's words suggest.

use serde_json::{Map, Value, json};

use super::super::insert_path;

/// The interface types of the tunnel kinds, each the prefix of the interface names of its
/// kind.
const KINDS: [&str; 9] = [
    "PPTP",
    "L2TP",
    "SSTP",
    "OpenVPN",
    "Wireguard",
    "IPIP",
    "Gre",
    "EoIP",
    "IPv6in4",
];

/// Adds the type of the tunnel interface `name` and the fields of one of its lines.
pub(super) fn extend(fields: &mut Map<String, Value>, name: &str, command: &[String]) {
    if let Some(kind) = KINDS.into_iter().find(|kind| {
        name.strip_prefix(kind).is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) {
        drop(fields.insert("type".to_owned(), Value::String(kind.to_owned())));
    } else {
        return;
    }
    match command {
        [peer, value] if peer == "peer" => {
            drop(fields.insert("peer".to_owned(), json!(value)));
        }
        [state] if state == "up" => {
            drop(fields.insert("up".to_owned(), json!(true)));
        }
        [tunnel, end, value]
            if tunnel == "tunnel" && matches!(end.as_str(), "source" | "destination") =>
        {
            insert_path(fields, &["tunnel", end], json!(value));
        }
        [tunnel, eoip, id, value] if tunnel == "tunnel" && eoip == "eoip" && id == "id" => {
            if let Ok(number) = value.parse::<u64>() {
                insert_path(fields, &["tunnel", "eoip", "id"], json!(number));
            }
        }
        _ => {}
    }
}
