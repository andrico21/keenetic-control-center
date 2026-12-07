//! `show rc dyndns` and `show dyndns` in the shape of a 5.1.10 router.
//!
//! Captured: the profiles are an object keyed by name, a profile that has no option set but
//! `send-address` lists only that, and `show dyndns` is a list with one row per profile of
//! `profile`, `type`, `domain`, `status`, `message`, `status6`, `message6` and `regtime`.
//! Assumed: the members of the other options (`type`, `domain`, `username`, `password`,
//! `url`, `update-interval`), taken from the CLI words that set them.

use serde_json::{Map, Value, json};

use super::matching;

/// A synthetic stored-credential marker, as other projections print a stored secret.
const NS3_PRESENCE: &str = "000000000000000000000000";

/// The options of one profile, from the configuration lines that name it.
fn options(words: &[String]) -> Option<(String, Value)> {
    let [keyword, rest @ ..] = words else {
        return None;
    };
    let value = match (keyword.as_str(), rest) {
        ("type" | "domain" | "username" | "url", [text]) => Value::String(text.clone()),
        ("password", [_]) => json!({"ns3": NS3_PRESENCE}),
        ("send-address", []) => Value::Bool(true),
        ("update-interval", [days, _, hours, _, minutes, _, seconds, _]) => {
            let number = |text: &String| text.parse::<u64>().map_or(Value::Null, Value::from);
            json!({
                "days": number(days),
                "hours": number(hours),
                "minutes": number(minutes),
                "seconds": number(seconds),
            })
        }
        ("update-interval", [days, _]) => json!({"days": days.parse::<u64>().unwrap_or(0)}),
        _ => return None,
    };
    Some((keyword.clone(), value))
}

/// `show rc dyndns`: `{"profile": {<name>: {<option>: <value>}}}`; absent when no profile
/// is configured.
pub(super) fn project(command_lines: &[Vec<String>]) -> Option<Value> {
    let mut profiles = Map::new();
    for words in matching(command_lines, &["dyndns", "profile"]) {
        let Some((name, option)) = words.split_first() else {
            continue;
        };
        let profile = profiles
            .entry(name.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let (Some(members), Some((member, value))) = (profile.as_object_mut(), options(option)) {
            drop(members.insert(member, value));
        }
    }
    (!profiles.is_empty()).then(|| json!({"profile": profiles}))
}

/// `show dyndns`: one row per configured profile.
pub(super) fn shown(command_lines: &[Vec<String>]) -> Value {
    let profiles = project(command_lines)
        .and_then(|found| found.get("profile").cloned())
        .and_then(|found| found.as_object().cloned())
        .unwrap_or_default();
    Value::Array(
        profiles
            .into_iter()
            .map(|(name, profile)| {
                let text = |member: &str| {
                    profile
                        .get(member)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                json!({
                    "profile": name,
                    "type": text("type"),
                    "domain": text("domain"),
                    "status": "ok",
                    "message": "updated",
                    "status6": "ok",
                    "message6": "updated",
                    "regtime": "0",
                })
            })
            .collect(),
    )
}
