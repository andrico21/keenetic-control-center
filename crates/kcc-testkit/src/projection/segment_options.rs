//! Speed limit, multicast and IPv6 subnet projections in the shapes of a 5.1.10 router.
//!
//! Captured on a KN-1811 5.1.10: `show rc ip traffic-shape` lists `host` rows `{mac, rate}`
//! with `rate` a number; `show rc mdns` keeps `reflector.disable` as `true`; `show rc
//! igmp-proxy` and `show rc pppoe pass` are empty objects while nothing is set;
//! `show rc ipv6 subnet` keys each subnet by its name with `bind` (text), `mode.<mode>`
//! (`true`), `number` (text) and `prefix.length` (number); `show rc interface` keeps a
//! segment's limit as `traffic-shape.rate` (text) and its IGMP roles as `igmp.<role>`
//! (`true`). Assumed from the catalog (not captured): the `asymmetric` and `schedule`
//! members of a limit, `ip traffic-shape unknown-host.rate`, `igmp-proxy.fast-leave`,
//! `igmp-proxy.force.<version>` (`true`), `mdns.reflector.enforce`, the single
//! `pppoe.pass.through` object with `wan-iface` and `lan-iface`, `prefix.delegate` and the
//! `dns-server` members `address1`, `address2` and `disable`.

use serde_json::{Map, Value, json};

use super::matching;

/// The `ip traffic-shape` node of `show rc`, or `None` while no limit is set.
pub(super) fn traffic_shape(lines: &[Vec<String>]) -> Option<Value> {
    let hosts: Vec<Value> = matching(lines, &["ip", "traffic-shape", "host"])
        .filter_map(|words| {
            let (mac, tail) = words.split_first()?;
            let mut row = Map::new();
            drop(row.insert("mac".to_owned(), json!(mac)));
            limit(&mut row, tail, Value::from)?;
            Some(Value::Object(row))
        })
        .collect();
    let unknown = matching(lines, &["ip", "traffic-shape", "unknown-host"]).find_map(|words| {
        let mut row = Map::new();
        limit(&mut row, words, Value::from)?;
        Some(Value::Object(row))
    });
    let mut node = Map::new();
    if !hosts.is_empty() {
        drop(node.insert("host".to_owned(), Value::Array(hosts)));
    }
    if let Some(row) = unknown {
        drop(node.insert("unknown-host".to_owned(), row));
    }
    (!node.is_empty()).then_some(Value::Object(node))
}

/// The members of a limit line `rate <n> [asymmetric <n>] [schedule <name>]`, each number
/// made a value by `number`; `None` for a line that is not one.
fn limit(row: &mut Map<String, Value>, words: &[String], number: fn(u64) -> Value) -> Option<()> {
    let mut rest = words.iter();
    if rest.next().map(String::as_str) != Some("rate") {
        return None;
    }
    drop(row.insert("rate".to_owned(), number(rest.next()?.parse().ok()?)));
    while let Some(keyword) = rest.next() {
        let value = rest.next()?;
        match keyword.as_str() {
            "asymmetric" => drop(row.insert("asymmetric".to_owned(), number(value.parse().ok()?))),
            "schedule" => drop(row.insert("schedule".to_owned(), json!(value))),
            _ => return None,
        }
    }
    Some(())
}

/// The `traffic-shape` and `igmp` members one `interface` line adds to the interface's
/// object `fields`.
pub(super) fn interface_line(fields: &mut Map<String, Value>, command: &[String]) {
    match command {
        [keyword, role] if keyword == "igmp" => {
            let roles = fields.entry("igmp").or_insert_with(|| json!({}));
            if let Some(members) = roles.as_object_mut() {
                drop(members.insert(role.clone(), Value::Bool(true)));
            }
        }
        [keyword, tail @ ..] if keyword == "traffic-shape" => {
            let mut row = Map::new();
            if limit(&mut row, tail, |rate| Value::String(rate.to_string())).is_some() {
                drop(fields.insert("traffic-shape".to_owned(), Value::Object(row)));
            }
        }
        _ => {}
    }
}

/// The `mdns` node of `show rc`, or `None` while the router has no `mdns` line.
pub(super) fn mdns(lines: &[Vec<String>]) -> Option<Value> {
    let mut reflector = Map::new();
    for words in matching(lines, &["mdns", "reflector"]) {
        if let [flag] = words {
            drop(reflector.insert(flag.clone(), Value::Bool(true)));
        }
    }
    let present = lines
        .iter()
        .any(|line| line.first().is_some_and(|word| word == "mdns"));
    let mut node = Map::new();
    if !reflector.is_empty() {
        drop(node.insert("reflector".to_owned(), Value::Object(reflector)));
    }
    present.then_some(Value::Object(node))
}

/// The `igmp-proxy` node of `show rc`, or `None` while the router has no such line.
pub(super) fn igmp_proxy(lines: &[Vec<String>]) -> Option<Value> {
    let mut node = Map::new();
    for words in matching(lines, &["igmp-proxy"]) {
        match words {
            [flag] if flag == "fast-leave" => {
                drop(node.insert(flag.clone(), Value::Bool(true)));
            }
            [flag, version] if flag == "force" => {
                drop(node.insert(flag.clone(), json!({ version: true })));
            }
            _ => {}
        }
    }
    let present = lines
        .iter()
        .any(|line| line.first().is_some_and(|word| word == "igmp-proxy"));
    present.then_some(Value::Object(node))
}

/// The `pppoe.pass` node of `show rc`: the one `through` pair, an empty object without it.
pub(super) fn pppoe_pass(lines: &[Vec<String>]) -> Value {
    let through = matching(lines, &["pppoe", "pass", "through"]).find_map(|words| match words {
        [wan, lan] => Some(json!({"wan-iface": wan, "lan-iface": lan})),
        _ => None,
    });
    through.map_or_else(|| json!({}), |pair| json!({"through": pair}))
}

/// The `ipv6.subnet` node of `show rc`, or `None` while no subnet is configured.
pub(super) fn ipv6_subnets(lines: &[Vec<String>]) -> Option<Value> {
    let mut subnets = Map::new();
    for words in matching(lines, &["ipv6", "subnet"]) {
        let Some((name, tail)) = words.split_first() else {
            continue;
        };
        let entry = subnets
            .entry(name.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(fields) = entry.as_object_mut() else {
            continue;
        };
        match tail {
            [keyword, value] if keyword == "bind" || keyword == "number" => {
                drop(fields.insert(keyword.clone(), json!(value)));
            }
            [keyword, mode] if keyword == "mode" => {
                drop(fields.insert(keyword.clone(), json!({ mode: true })));
            }
            [prefix, kind, value] if prefix == "prefix" => {
                let number = value
                    .parse::<u64>()
                    .map_or_else(|_| json!(value), Value::from);
                let members = fields
                    .entry(prefix.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(object) = members.as_object_mut() {
                    drop(object.insert(kind.clone(), number));
                }
            }
            [keyword, servers @ ..] if keyword == "dns-server" => {
                drop(fields.insert(keyword.clone(), dns_servers(servers)));
            }
            _ => {}
        }
    }
    (!subnets.is_empty()).then_some(Value::Object(subnets))
}

/// The members of a `dns-server` line: `disable`, or `address1` and `address2`.
fn dns_servers(servers: &[String]) -> Value {
    match servers {
        [flag] if flag == "disable" => json!({"disable": true}),
        [first, second] => json!({"address1": first, "address2": second}),
        [first] => json!({"address1": first}),
        _ => json!({}),
    }
}
