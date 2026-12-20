//! The DNS entries of `show rc` beyond the servers, in the shapes of a 5.1.10 router.
//!
//! `object-group.fqdn` is a map keyed by list name of `{description, include[{address}],
//! exclude[{address}]}` with only the members the list has (captured: `description`,
//! `include`; `exclude` assumed alike). `dns-proxy.route[]` rows are `{group, gateway,
//! interface, auto, reject, comment, index}` with only the given target words, the flags
//! as `true` only when set (assumed), an empty `comment` and an opaque 32-hex-digit
//! `index` (captured with both flags set); a policy's `dns-proxy.route[]` rows are the same
//! (assumed: no captured policy had one). `ip.host[]` rows are `{domain, address}`, the
//! catalog's argument names (assumed: no captured router had a static record).

use core::net::IpAddr;

use serde_json::{Map, Value, json};

use super::{access_list::hex, matching};

/// The `object-group` node: the configured domain lists (`fqdn`) and keyword lists
/// (`fqdn-keyword`), or `None` without any.
pub(super) fn object_groups(lines: &[Vec<String>]) -> Option<Value> {
    let mut kinds = Map::new();
    for kind in ["fqdn", "fqdn-keyword"] {
        let lists = lists(lines, kind);
        if !lists.is_empty() {
            drop(kinds.insert(kind.to_owned(), Value::Object(lists)));
        }
    }
    (!kinds.is_empty()).then_some(Value::Object(kinds))
}

/// The lists of the object group kind `group_kind`, keyed by name.
fn lists(lines: &[Vec<String>], group_kind: &str) -> Map<String, Value> {
    let mut lists = Map::new();
    for words in matching(lines, &["object-group", group_kind]) {
        let Some((name, rest)) = words.split_first() else {
            continue;
        };
        let list = lists
            .entry(name.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(members) = list.as_object_mut() else {
            continue;
        };
        match rest {
            [keyword, text] if keyword == "description" => {
                drop(members.insert("description".to_owned(), json!(text)));
            }
            [kind, address] if kind == "include" || kind == "exclude" => {
                let rows = members.entry(kind.clone()).or_insert_with(|| json!([]));
                if let Some(entries) = rows.as_array_mut() {
                    entries.push(json!({ "address": address }));
                }
            }
            _ => {}
        }
    }
    lists
}

/// The `ip host` rows, or `None` without any.
pub(super) fn hosts(lines: &[Vec<String>]) -> Option<Value> {
    let rows: Vec<Value> = matching(lines, &["ip", "host"])
        .filter_map(|words| match words {
            [domain, address] => Some(json!({ "domain": domain, "address": address })),
            _ => None,
        })
        .collect();
    (!rows.is_empty()).then_some(Value::Array(rows))
}

/// The `dns-proxy route` rows, or `None` without any.
pub(super) fn routes(lines: &[Vec<String>]) -> Option<Value> {
    let rows: Vec<Value> = matching(lines, &["dns-proxy", "route", "object-group"])
        .filter_map(route_row)
        .collect();
    (!rows.is_empty()).then_some(Value::Array(rows))
}

/// The row of one route's words: the list, the target words, then `auto` and `reject`.
pub(super) fn route_row(words: &[String]) -> Option<Value> {
    let (group, rest) = words.split_first()?;
    let mut row = Map::new();
    drop(row.insert("group".to_owned(), json!(group)));
    let (targets, flags): (Vec<&String>, Vec<&String>) = rest
        .iter()
        .partition(|word| !matches!(word.as_str(), "auto" | "reject"));
    match targets.as_slice() {
        [gateway, interface] => {
            drop(row.insert("gateway".to_owned(), json!(gateway)));
            drop(row.insert("interface".to_owned(), json!(interface)));
        }
        [single] if single.parse::<IpAddr>().is_ok() => {
            drop(row.insert("gateway".to_owned(), json!(single)));
        }
        [single] => drop(row.insert("interface".to_owned(), json!(single))),
        _ => return None,
    }
    for flag in flags {
        drop(row.insert(flag.clone(), json!(true)));
    }
    drop(row.insert("comment".to_owned(), json!("")));
    drop(row.insert("index".to_owned(), json!(hex(&words.join(" ")))));
    Some(Value::Object(row))
}
