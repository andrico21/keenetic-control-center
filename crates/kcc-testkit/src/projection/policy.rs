//! The `show rc ip policy` projection: one object per policy, as firmware 5.1.10 answers.

use core::net::Ipv4Addr;

use serde_json::{Map, Value, json};

use super::{dns_entries::route_row, matching};

/// Projects every `ip policy <name>` context and its lines into the policy's object.
pub(super) fn project(lines: &[Vec<String>]) -> Value {
    let mut policies = Map::new();
    for words in matching(lines, &["ip", "policy"]) {
        let Some((name, command)) = words.split_first() else {
            continue;
        };
        let entry = policies
            .entry(name.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(policy) = entry {
            add(policy, command);
        }
    }
    Value::Object(policies)
}

/// Adds the configured line `command` to the object `policy`.
fn add(policy: &mut Map<String, Value>, command: &[String]) {
    match command {
        [keyword, text @ ..] if keyword == "description" && !text.is_empty() => {
            drop(policy.insert("description".to_owned(), json!(text.join(" "))));
        }
        [flag] if flag == "multipath" || flag == "standalone" => {
            drop(policy.insert(flag.clone(), Value::Bool(true)));
        }
        [keyword, global, interface, rest @ ..] if keyword == "permit" && global == "global" => {
            let mut row = json!({"enabled": true, "interface": interface, "no": false});
            if let ([order, number], Value::Object(fields)) = (rest, &mut row)
                && order == "order"
            {
                drop(fields.insert("order".to_owned(), number_or_text(number)));
            }
            push(policy, "permit", row);
        }
        [keyword, interface, direction, value]
            if keyword == "rate-limit" && (direction == "input" || direction == "output") =>
        {
            rate_limit(policy, interface, direction, value);
        }
        [dns, route, group, rest @ ..]
            if dns == "dns-proxy" && route == "route" && group == "object-group" =>
        {
            if let Some(row) = route_row(rest) {
                let Value::Object(proxy) = policy
                    .entry("dns-proxy")
                    .or_insert_with(|| Value::Object(Map::new()))
                else {
                    return;
                };
                push(proxy, "route", row);
            }
        }
        [keyword, rest @ ..] if keyword == "route" => {
            if let Some(row) = route(rest) {
                push(policy, "route", row);
            }
        }
        _ => {}
    }
}

/// Sets the `direction` limit `value` (`auto` or a rate) of `interface`'s `rate-limit` row.
fn rate_limit(policy: &mut Map<String, Value>, interface: &str, direction: &str, value: &str) {
    let limit = if value == "auto" {
        json!({"auto": true})
    } else {
        json!({"rate": value})
    };
    let Value::Array(rows) = policy
        .entry("rate-limit")
        .or_insert_with(|| Value::Array(Vec::new()))
    else {
        return;
    };
    let existing = rows
        .iter_mut()
        .filter_map(Value::as_object_mut)
        .find(|row| row.get("interface").and_then(Value::as_str) == Some(interface));
    match existing {
        Some(row) => drop(row.insert(direction.to_owned(), limit)),
        None => rows.push(json!({"interface": interface, direction: limit})),
    }
}

/// The row of `route <network> <mask>|<host> <gateway>|<interface> [<metric>]`, in the
/// field names of a `show rc ip route` row.
fn route(words: &[String]) -> Option<Value> {
    let (mut row, rest) = match words {
        [network, mask, rest @ ..] if is_mask(mask) => {
            (json!({"network": network, "mask": mask}), rest)
        }
        [host, rest @ ..] => (json!({"host": host}), rest),
        [] => return None,
    };
    let fields = row.as_object_mut()?;
    let (hop, metric) = rest.split_first()?;
    let kind = if hop.parse::<Ipv4Addr>().is_ok() {
        "gateway"
    } else {
        "interface"
    };
    drop(fields.insert(kind.to_owned(), json!(hop)));
    if let [number] = metric {
        drop(fields.insert("metric".to_owned(), number_or_text(number)));
    }
    drop(fields.insert("auto".to_owned(), Value::Bool(false)));
    drop(fields.insert("reject".to_owned(), Value::Bool(false)));
    Some(row)
}

/// Whether `word` is a dotted network mask.
fn is_mask(word: &str) -> bool {
    word.parse::<Ipv4Addr>().is_ok_and(|mask| {
        let bits = u32::from(mask);
        bits.leading_ones().saturating_add(bits.trailing_zeros()) == 32
    })
}

/// `word` as a JSON number when it is one, else as text.
fn number_or_text(word: &str) -> Value {
    word.parse::<u64>()
        .map_or_else(|_text| json!(word), |number| json!(number))
}

/// Appends `row` to the list member `key` of `policy`.
fn push(policy: &mut Map<String, Value>, key: &str, row: Value) {
    if let Value::Array(rows) = policy
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        rows.push(row);
    }
}
