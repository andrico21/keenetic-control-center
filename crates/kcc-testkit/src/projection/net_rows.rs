//! The configured routes, forwards and NAT rows as a 5.1.10 router names their members.
//!
//! These are the rows of `show rc ip route`, `show rc ipv6 route`, `show rc ip static` and
//! `show rc ip nat`, and the static rows of `show ip route` and `show ipv6 route`, built from
//! the configuration lines the way the real capture shows them.

use core::net::Ipv4Addr;

use serde_json::{Map, Value, json};

use super::matching;

/// The protocol words of an `ip static` line.
const PROTOCOLS: [&str; 6] = ["tcp", "udp", "tcpudp", "icmp", "gre", "ipip"];

/// Whether `word` is a contiguous IPv4 netmask.
fn is_mask(word: &str) -> bool {
    word.parse::<Ipv4Addr>().is_ok_and(|mask| {
        let bits = u32::from(mask);
        bits.leading_ones().saturating_add(bits.trailing_zeros()) == 32
    })
}

/// Whether `word` is a MAC address.
fn is_mac(word: &str) -> bool {
    word.split(':').count() == 6
        && word
            .split(':')
            .all(|pair| pair.len() == 2 && pair.chars().all(|digit| digit.is_ascii_hexdigit()))
}

/// The opaque id of the row at `position`.
fn index(position: usize) -> Value {
    Value::String(position.to_string())
}

/// One `ip route` row: `network` and `mask` (or `host`), `gateway`, `interface`, the
/// `auto` and `reject` flags, `comment` and `index`.
fn route(words: &[String], position: usize) -> Option<Map<String, Value>> {
    let mut row = Map::new();
    let rest = match words {
        [default, rest @ ..] if default == "default" => {
            drop(row.insert("network".to_owned(), json!("0.0.0.0")));
            drop(row.insert("mask".to_owned(), json!("0.0.0.0")));
            rest
        }
        [network, mask, rest @ ..] if is_mask(mask) && network.parse::<Ipv4Addr>().is_ok() => {
            drop(row.insert("network".to_owned(), json!(network)));
            drop(row.insert("mask".to_owned(), json!(mask)));
            rest
        }
        [host, rest @ ..] => {
            drop(row.insert("host".to_owned(), json!(host)));
            rest
        }
        [] => return None,
    };
    tail(&mut row, rest, position);
    Some(row)
}

/// The members the words after a route's destination give: the gateway (an address), the
/// interface, `auto`, `reject`, a metric and the note.
fn tail(row: &mut Map<String, Value>, rest: &[String], position: usize) {
    let (mut auto, mut reject, mut comment) = (false, false, String::new());
    for word in rest {
        if word == "auto" {
            auto = true;
        } else if word == "reject" {
            reject = true;
        } else if word.parse::<Ipv4Addr>().is_ok() && !row.contains_key("gateway") {
            drop(row.insert("gateway".to_owned(), json!(word)));
        } else if let Ok(metric) = word.parse::<u32>() {
            drop(row.insert("metric".to_owned(), json!(metric)));
        } else if !row.contains_key("interface") {
            drop(row.insert("interface".to_owned(), json!(word)));
        } else {
            comment.clone_from(word);
        }
    }
    drop(row.insert("auto".to_owned(), json!(auto)));
    drop(row.insert("reject".to_owned(), json!(reject)));
    drop(row.insert("comment".to_owned(), json!(comment)));
    drop(row.insert("index".to_owned(), index(position)));
}

/// The `show rc ip route` rows.
pub(super) fn routes(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        matching(command_lines, &["ip", "route"])
            .enumerate()
            .filter_map(|(position, words)| route(words, position).map(Value::Object))
            .collect(),
    )
}

/// The `show rc ipv6 route` rows: `prefix`, `interface`, `gateway`, `comment`, `index`.
pub(super) fn routes_v6(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        matching(command_lines, &["ipv6", "route"])
            .enumerate()
            .filter_map(|(position, words)| {
                let (prefix, rest) = words.split_first()?;
                let mut row = Map::new();
                drop(row.insert("prefix".to_owned(), json!(prefix)));
                for word in rest {
                    let member = if word.contains(':') {
                        "gateway"
                    } else {
                        "interface"
                    };
                    drop(row.insert(member.to_owned(), json!(word)));
                }
                drop(row.insert("comment".to_owned(), json!("")));
                drop(row.insert("index".to_owned(), index(position)));
                Some(Value::Object(row))
            })
            .collect(),
    )
}

/// The `show rc ip static` rows: `protocol`, `interface` (or `address` and `mask`), `port`
/// (and `end-port`), `to-address`, `to-host` or `to-interface`, `to-port`, `comment`,
/// `disable` and `index`.
pub(super) fn forwards(command_lines: &[Vec<String>]) -> Value {
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    for words in matching(command_lines, &["ip", "static"]) {
        if let [only] = words
            && only == "disable"
        {
            if let Some(last) = rows.last_mut() {
                drop(last.insert("disable".to_owned(), json!(true)));
            }
            continue;
        }
        let position = rows.len();
        rows.push(forward(words, position));
    }
    Value::Array(rows.into_iter().map(Value::Object).collect())
}

/// The member the `word` after the incoming side of an `ip static` rule gives.
///
/// That is the port, the last port of a range, the target (an address, a MAC address or an
/// interface) or the port there; `None` for the note that follows the target.
fn forward_member(row: &Map<String, Value>, word: &str) -> Option<&'static str> {
    let has_target = ["to-address", "to-host", "to-interface"]
        .iter()
        .any(|member| row.contains_key(*member));
    if word.parse::<u16>().is_ok() {
        return Some(if !row.contains_key("port") {
            "port"
        } else if has_target {
            "to-port"
        } else {
            "end-port"
        });
    }
    if has_target {
        None
    } else if word.parse::<Ipv4Addr>().is_ok() {
        Some("to-address")
    } else if is_mac(word) {
        Some("to-host")
    } else {
        Some("to-interface")
    }
}

/// One `ip static` row from the words after `ip static`.
fn forward(words: &[String], position: usize) -> Map<String, Value> {
    let mut row = Map::new();
    let mut rest = words;
    if let Some((protocol, after)) = rest.split_first()
        && PROTOCOLS.contains(&protocol.as_str())
    {
        drop(row.insert("protocol".to_owned(), json!(protocol)));
        rest = after;
    }
    match rest {
        [address, mask, after @ ..] if is_mask(mask) && address.parse::<Ipv4Addr>().is_ok() => {
            drop(row.insert("address".to_owned(), json!(address)));
            drop(row.insert("mask".to_owned(), json!(mask)));
            rest = after;
        }
        [interface, after @ ..] => {
            drop(row.insert("interface".to_owned(), json!(interface)));
            rest = after;
        }
        [] => {}
    }
    let mut comment = String::new();
    for word in rest.iter().filter(|word| *word != "through") {
        match forward_member(&row, word) {
            Some(name) => drop(row.insert(name.to_owned(), json!(word))),
            None => comment.clone_from(word),
        }
    }
    drop(row.insert("comment".to_owned(), json!(comment)));
    drop(row.insert("index".to_owned(), index(position)));
    row
}

/// The `show rc ip nat` rows: `{interface}`, or the flag row `{sstp: true}`.
pub(super) fn nat(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        matching(command_lines, &["ip", "nat"])
            .filter_map(|words| words.first())
            .map(|word| {
                if word == "sstp" {
                    json!({"sstp": true})
                } else {
                    json!({"interface": word})
                }
            })
            .collect(),
    )
}

/// The static rows of `show ip route`: the routes of the configuration as the router lists
/// them in its table (`proto: static`).
pub(super) fn table(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        matching(command_lines, &["ip", "route"])
            .enumerate()
            .filter_map(|(position, words)| route(words, position))
            .map(|row| {
                let text = |name: &str| row.get(name).and_then(Value::as_str);
                let destination = match (text("network"), text("mask"), text("host")) {
                    (Some(network), Some(mask), _) => {
                        let bits = mask
                            .parse::<Ipv4Addr>()
                            .map_or(0, |parsed| u32::from(parsed).count_ones());
                        format!("{network}/{bits}")
                    }
                    (_, _, host) => format!("{}/32", host.unwrap_or_default()),
                };
                let flag = |name: &str| row.get(name).and_then(Value::as_bool).unwrap_or_default();
                let mut shown = Map::new();
                drop(shown.insert("destination".to_owned(), json!(destination)));
                drop(shown.insert("flags".to_owned(), json!("U")));
                drop(shown.insert("floating".to_owned(), json!(flag("auto"))));
                drop(shown.insert(
                    "gateway".to_owned(),
                    json!(text("gateway").unwrap_or("0.0.0.0")),
                ));
                if let Some(interface) = text("interface") {
                    drop(shown.insert("interface".to_owned(), json!(interface)));
                }
                drop(shown.insert(
                    "metric".to_owned(),
                    row.get("metric").cloned().unwrap_or_else(|| json!(0_u32)),
                ));
                drop(shown.insert("proto".to_owned(), json!("static")));
                drop(shown.insert("rejecting".to_owned(), json!(flag("reject"))));
                drop(shown.insert("static".to_owned(), json!(true)));
                Value::Object(shown)
            })
            .collect(),
    )
}

/// The static rows of `show ipv6 route`.
pub(super) fn table_v6(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        routes_v6(command_lines)
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let text = |name: &str| row.get(name).and_then(Value::as_str);
                let mut shown = Map::new();
                drop(shown.insert(
                    "destination".to_owned(),
                    json!(text("prefix").unwrap_or_default()),
                ));
                drop(shown.insert("flags".to_owned(), json!("U")));
                drop(shown.insert("floating".to_owned(), json!(false)));
                drop(shown.insert("gateway".to_owned(), json!(text("gateway").unwrap_or("::"))));
                if let Some(interface) = text("interface") {
                    drop(shown.insert("interface".to_owned(), json!(interface)));
                }
                drop(shown.insert("metric".to_owned(), json!(1024_u32)));
                drop(shown.insert("proto".to_owned(), json!("static")));
                drop(shown.insert("rejecting".to_owned(), json!(false)));
                drop(shown.insert("static".to_owned(), json!(true)));
                Value::Object(shown)
            })
            .collect(),
    )
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::{forwards, nat, routes, routes_v6, table};

    /// The configuration lines of `texts`, as the words of each.
    fn lines(texts: &[&str]) -> Vec<Vec<String>> {
        texts
            .iter()
            .map(|text| text.split_whitespace().map(str::to_owned).collect())
            .collect()
    }

    /// Todo 33: the rows name their members the way a 5.1.10 router does.
    #[test]
    fn routes_name_their_members() {
        let configured = lines(&[
            "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP auto reject text-9",
            "ip route 203.0.113.1 ISP 7",
            "ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
        ]);

        assert_eq!(
            routes(&configured),
            json!([
                {"network": "198.51.100.0", "mask": "255.255.255.0", "gateway": "192.0.2.254",
                 "interface": "ISP", "auto": true, "reject": true, "comment": "text-9",
                 "index": "0"},
                {"host": "203.0.113.1", "interface": "ISP", "metric": 7_u32, "auto": false,
                 "reject": false, "comment": "", "index": "1"},
            ])
        );
        assert_eq!(
            routes_v6(&configured),
            json!([{"prefix": "2001:db8:7::/64", "interface": "ISP", "gateway": "2001:db8::1",
                    "comment": "", "index": "0"}])
        );
        assert_eq!(
            table(&configured).pointer("/0/destination"),
            Some(&json!("198.51.100.0/24"))
        );
        assert_eq!(
            table(&configured).pointer("/1/destination"),
            Some(&json!("203.0.113.1/32"))
        );
    }

    /// Todo 33: forwarding rows keep their members, the `disable` line marks the rule before
    /// it, and the `sstp` NAT flag is a row of its own.
    #[test]
    fn forwards_name_their_members() {
        let configured = lines(&[
            "ip static tcp ISP 8080 02:00:00:00:31:01 80 text-10",
            "ip static disable",
            "ip static Bridge0 ISP",
            "ip static udp 203.0.113.0 255.255.255.0 5000 through 5010 192.0.2.5",
            "ip nat Bridge0",
            "ip nat sstp",
        ]);

        assert_eq!(
            forwards(&configured),
            json!([
                {"protocol": "tcp", "interface": "ISP", "port": "8080",
                 "to-host": "02:00:00:00:31:01", "to-port": "80", "comment": "text-10",
                 "index": "0", "disable": true},
                {"interface": "Bridge0", "to-interface": "ISP", "comment": "", "index": "1"},
                {"protocol": "udp", "address": "203.0.113.0", "mask": "255.255.255.0",
                 "port": "5000", "end-port": "5010", "to-address": "192.0.2.5", "comment": "",
                 "index": "2"},
            ])
        );
        assert_eq!(
            nat(&configured),
            json!([{"interface": "Bridge0"}, {"sstp": true}])
        );
    }
}
