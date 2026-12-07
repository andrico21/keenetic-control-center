//! The mesh settings and the automatic-update policy in the shape of `show rc` on 5.1.10.
//!
//! `mws.auto-ap-shutdown` is a flag, `mws.backhaul` an object, `mws.member[]` rows and
//! `components.auto-update` holds `disable`, `channel` and `schedule` as they are set.

use serde_json::{Map, Value, json};

use super::{insert_path, matching};

/// Adds the `mws` members the configuration lines set to `root`; a member no line sets
/// stays absent.
pub(super) fn extend_mws(root: &mut Map<String, Value>, command_lines: &[Vec<String>]) {
    if matching(command_lines, &["mws", "auto-ap-shutdown"])
        .next()
        .is_some()
    {
        insert_path(root, &["mws", "auto-ap-shutdown"], json!(true));
    }
    if matching(command_lines, &["mws", "backhaul", "shutdown"])
        .next()
        .is_some()
    {
        insert_path(root, &["mws", "backhaul"], json!({"shutdown": true}));
    }
    let members: Vec<Value> = matching(command_lines, &["mws", "member"])
        .filter_map(|words| match words {
            [member, update, channel, name] if update == "update" && channel == "channel" => {
                Some(json!({"member": member, "update": {"channel": name}}))
            }
            _ => None,
        })
        .collect();
    if !members.is_empty() {
        insert_path(root, &["mws", "member"], Value::Array(members));
    }
}

/// Adds `components.auto-update` to `root` when a line sets any of its members.
pub(super) fn extend_components(root: &mut Map<String, Value>, command_lines: &[Vec<String>]) {
    let mut policy = Map::new();
    for words in matching(command_lines, &["components", "auto-update"]) {
        match words {
            [disable] if disable == "disable" => {
                drop(policy.insert("disable".to_owned(), json!(true)));
            }
            [member, value] if member == "channel" || member == "schedule" => {
                drop(policy.insert(member.clone(), json!(value)));
            }
            _ => {}
        }
    }
    if !policy.is_empty() {
        insert_path(root, &["components", "auto-update"], Value::Object(policy));
    }
}
