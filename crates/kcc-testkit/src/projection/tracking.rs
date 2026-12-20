//! The tracking objects of `show rc track` and `show track object`, and the `vrrp` member of
//! an interface of `show rc interface`.
//!
//! No router that kcc captured keeps a tracking object or a VRRP group, so these shapes are
//! assumed: `track` is a map keyed by id of `{"ip-routing": {"interface"}}` or
//! `{"list-boolean": {"composition"}}`, `show track object` a map keyed by id of `{id,
//! type, state}` with the state `up`, and an interface's `vrrp.group` a list of `{group,
//! track: [{track, decrement}]}` rows.

use serde_json::{Map, Value, json};

use super::matching;

/// The `track` node, or `None` without any tracking object.
pub(super) fn node(lines: &[Vec<String>]) -> Option<Value> {
    let objects = objects(lines, |kind, rest| match (kind, rest) {
        ("ip-routing", ["interface", interface]) => {
            Some(json!({"ip-routing": {"interface": interface}}))
        }
        ("list-boolean", [composition]) => {
            Some(json!({"list-boolean": {"composition": composition}}))
        }
        _ => None,
    });
    (!objects.is_empty()).then_some(Value::Object(objects))
}

/// The answer of `show track object`: one row per object, the state up.
pub(super) fn shown(lines: &[Vec<String>]) -> Value {
    Value::Object(
        matching(lines, &["track"])
            .filter_map(|words| {
                let [kind, id, ..] = words else {
                    return None;
                };
                Some((id.clone(), json!({"id": id, "type": kind, "state": "up"})))
            })
            .collect(),
    )
}

/// The objects of the `track` lines, each row built from the kind and the words after the id.
fn objects(
    lines: &[Vec<String>],
    row: impl Fn(&str, &[&str]) -> Option<Value>,
) -> Map<String, Value> {
    matching(lines, &["track"])
        .filter_map(|words| {
            let (kind, after_kind) = words.split_first()?;
            let (id, tail) = after_kind.split_first()?;
            let words_after: Vec<&str> = tail.iter().map(String::as_str).collect();
            Some((id.clone(), row(kind, &words_after)?))
        })
        .collect()
}

/// Adds the VRRP line `command` of an interface to its `vrrp.group` rows.
pub(super) fn vrrp_line(fields: &mut Map<String, Value>, command: &[String]) {
    let [vrrp, group, group_text, rest @ ..] = command else {
        return;
    };
    if vrrp != "vrrp" || group != "group" {
        return;
    }
    let number = group_text
        .parse::<u64>()
        .map_or_else(|_text| json!(group_text), |n| json!(n));
    let Some(Value::Array(rows)) = fields
        .entry("vrrp")
        .or_insert_with(|| json!({"group": []}))
        .get_mut("group")
    else {
        return;
    };
    let position = rows
        .iter()
        .position(|row| row.get("group") == Some(&number));
    let index = position.unwrap_or_else(|| {
        rows.push(json!({"group": number}));
        rows.len().saturating_sub(1)
    });
    let Some(row) = rows.get_mut(index).and_then(Value::as_object_mut) else {
        return;
    };
    if let [track, id, decrement, amount_text] = rest
        && track == "track"
        && decrement == "decrement"
    {
        let amount = amount_text
            .parse::<u64>()
            .map_or_else(|_text| json!(amount_text), |n| json!(n));
        let Some(tracked) = row
            .entry("track")
            .or_insert_with(|| json!([]))
            .as_array_mut()
        else {
            return;
        };
        tracked.retain(|existing| existing.get("track") != Some(&json!(id)));
        tracked.push(json!({"track": id, "decrement": amount}));
    }
}
